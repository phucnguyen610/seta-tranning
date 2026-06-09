package main

import (
    "context"
    "crypto/hmac"
    "crypto/rand"
    "crypto/sha256"
    "database/sql"
    "encoding/base64"
    "encoding/csv"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "log"
    "math/big"
    "net/http"
    "os"
    "strings"
    "sync"
    "time"

    _ "modernc.org/sqlite"
    "github.com/redis/go-redis/v9"
    "golang.org/x/crypto/bcrypt"
)

const (
    tokenSecretKey         = "seta-training-secret-key"
    jwtHeader              = `{"alg":"HS256","typ":"JWT"}`
    redisTeamChannel       = "team.activity"
    redisAssetChannel      = "asset.changes"
    defaultRedisAddress    = "localhost:6379"
    cacheTTL               = 300 * time.Second
    importWorkerCount      = 5
    maxCSVRecords          = 5000
)

type Server struct {
    db    *sql.DB
    redis *redis.Client
    ctx   context.Context
}

type User struct {
    ID        string    `json:"userId"`
    Username  string    `json:"username"`
    Email     string    `json:"email"`
    Role      string    `json:"role"`
    CreatedAt time.Time `json:"createdAt"`
}

func main() {
    db, err := sql.Open("sqlite", "file:app.db?_foreign_keys=on")
    if err != nil {
        log.Fatalf("open db: %v", err)
    }

    if err := createSchema(db); err != nil {
        log.Fatalf("init schema: %v", err)
    }

    redisAddr := getEnv("REDIS_ADDR", defaultRedisAddress)
    rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
    if _, err := rdb.Ping(context.Background()).Result(); err != nil {
        log.Printf("warning: redis not available (%v). continuing without caching/events", err)
    }

    ctx := context.Background()
    server := &Server{db: db, redis: rdb, ctx: ctx}
    go server.startEventListener(ctx)

    mux := http.NewServeMux()
    mux.HandleFunc("/register", server.withJSON(server.handleRegister))
    mux.HandleFunc("/login", server.withJSON(server.handleLogin))
    mux.HandleFunc("/users", server.authMiddleware(server.withJSON(server.handleListUsers)))
    mux.HandleFunc("/teams", server.authMiddleware(server.withJSON(server.handleTeams)))
    mux.HandleFunc("/teams/", server.authMiddleware(server.withJSON(server.handleTeamsResource)))
    mux.HandleFunc("/folders", server.authMiddleware(server.withJSON(server.handleFolders)))
    mux.HandleFunc("/folders/", server.authMiddleware(server.withJSON(server.handleFolderResource)))
    mux.HandleFunc("/notes/", server.authMiddleware(server.withJSON(server.handleNoteResource)))
    mux.HandleFunc("/share/folders/", server.authMiddleware(server.withJSON(server.handleShareFolder)))
    mux.HandleFunc("/share/notes/", server.authMiddleware(server.withJSON(server.handleShareNote)))
    mux.HandleFunc("/import-users", server.authMiddleware(server.withJSON(server.handleImportUsers)))

    addr := ":8080"
    log.Printf("starting server on %s", addr)
    log.Fatal(http.ListenAndServe(addr, mux))
}

func getEnv(key, fallback string) string {
    v := os.Getenv(key)
    if v == "" {
        return fallback
    }
    return v
}

func (s *Server) withJSON(fn func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "application/json")
        if err := fn(w, r); err != nil {
            handleError(w, err)
        }
    }
}

func handleError(w http.ResponseWriter, err error) {
    log.Printf("error: %v", err)
    var code int
    switch {
    case errors.Is(err, errUnauthorized):
        code = http.StatusUnauthorized
    case errors.Is(err, errForbidden):
        code = http.StatusForbidden
    case errors.Is(err, errNotFound):
        code = http.StatusNotFound
    case errors.Is(err, errBadRequest):
        code = http.StatusBadRequest
    default:
        code = http.StatusInternalServerError
    }
    w.WriteHeader(code)
    _ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

var (
    errUnauthorized = errors.New("unauthorized")
    errForbidden    = errors.New("forbidden")
    errNotFound     = errors.New("not found")
    errBadRequest   = errors.New("bad request")
)

type authContextKey string

func (s *Server) authMiddleware(next func(http.ResponseWriter, *http.Request) error) func(http.ResponseWriter, *http.Request) {
    return func(w http.ResponseWriter, r *http.Request) {
        token := parseBearerToken(r.Header.Get("Authorization"))
        if token == "" {
            handleError(w, errUnauthorized)
            return
        }
        claims, err := parseJWT(token)
        if err != nil {
            handleError(w, errUnauthorized)
            return
        }
        user, err := s.getUserByID(claims.UserID)
        if err != nil {
            handleError(w, errUnauthorized)
            return
        }
        ctx := context.WithValue(r.Context(), authContextKey("user"), user)
        r = r.WithContext(ctx)
        _ = next(w, r)
    }
}

func parseBearerToken(header string) string {
    if header == "" {
        return ""
    }
    parts := strings.SplitN(header, " ", 2)
    if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
        return ""
    }
    return parts[1]
}

type JWTClaims struct {
    UserID string `json:"userId"`
    Role   string `json:"role"`
    Exp    int64  `json:"exp"`
}

func generateJWT(claims JWTClaims) (string, error) {
    payload, err := json.Marshal(claims)
    if err != nil {
        return "", err
    }
    header := base64.RawURLEncoding.EncodeToString([]byte(jwtHeader))
    body := base64.RawURLEncoding.EncodeToString(payload)
    signature := signData(header + "." + body)
    return fmt.Sprintf("%s.%s.%s", header, body, signature), nil
}

func parseJWT(token string) (*JWTClaims, error) {
    parts := strings.Split(token, ".")
    if len(parts) != 3 {
        return nil, errUnauthorized
    }
    if !verifySignature(parts[0], parts[1], parts[2]) {
        return nil, errUnauthorized
    }
    decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
    if err != nil {
        return nil, errUnauthorized
    }
    var claims JWTClaims
    if err := json.Unmarshal(decoded, &claims); err != nil {
        return nil, errUnauthorized
    }
    if time.Now().Unix() > claims.Exp {
        return nil, errUnauthorized
    }
    return &claims, nil
}

func signData(data string) string {
    mac := hmac.New(sha256.New, []byte(tokenSecretKey))
    mac.Write([]byte(data))
    return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifySignature(header, body, sig string) bool {
    expected := signData(header + "." + body)
    return hmac.Equal([]byte(expected), []byte(sig))
}

func createSchema(db *sql.DB) error {
    statements := []string{
        `CREATE TABLE IF NOT EXISTS users (user_id TEXT PRIMARY KEY, username TEXT NOT NULL, email TEXT UNIQUE NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);`,
        `CREATE TABLE IF NOT EXISTS teams (team_id TEXT PRIMARY KEY, team_name TEXT NOT NULL, owner_id TEXT NOT NULL, created_at TEXT NOT NULL, FOREIGN KEY(owner_id) REFERENCES users(user_id) ON DELETE CASCADE);`,
        `CREATE TABLE IF NOT EXISTS team_managers (team_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY(team_id,user_id), FOREIGN KEY(team_id) REFERENCES teams(team_id) ON DELETE CASCADE, FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE);`,
        `CREATE TABLE IF NOT EXISTS team_members (team_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY(team_id,user_id), FOREIGN KEY(team_id) REFERENCES teams(team_id) ON DELETE CASCADE, FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE);`,
        `CREATE TABLE IF NOT EXISTS folders (folder_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL, FOREIGN KEY(owner_id) REFERENCES users(user_id) ON DELETE CASCADE);`,
        `CREATE TABLE IF NOT EXISTS notes (note_id TEXT PRIMARY KEY, folder_id TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL, FOREIGN KEY(folder_id) REFERENCES folders(folder_id) ON DELETE CASCADE);`,
        `CREATE TABLE IF NOT EXISTS shares (share_id TEXT PRIMARY KEY, asset_type TEXT NOT NULL, asset_id TEXT NOT NULL, user_id TEXT NOT NULL, access_type TEXT NOT NULL, created_at TEXT NOT NULL);`,
    }
    for _, stmt := range statements {
        if _, err := db.Exec(stmt); err != nil {
            return err
        }
    }
    return nil
}

type registerRequest struct {
    Username string `json:"username"`
    Email    string `json:"email"`
    Role     string `json:"role"`
    Password string `json:"password"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) error {
    if r.Method != http.MethodPost {
        return errBadRequest
    }
    var req registerRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        return errBadRequest
    }
    if req.Username == "" || req.Email == "" || req.Password == "" {
        return errBadRequest
    }
    if req.Role != "manager" && req.Role != "member" {
        return fmt.Errorf("role must be manager or member: %w", errBadRequest)
    }
    passwordHash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
    if err != nil {
        return err
    }
    userID := newID("usr")
    now := time.Now().Format(time.RFC3339Nano)
    _, err = s.db.Exec(`INSERT INTO users (user_id, username, email, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)`, userID, req.Username, req.Email, req.Role, string(passwordHash), now)
    if err != nil {
        return err
    }
    return json.NewEncoder(w).Encode(map[string]string{"userId": userID})
}

type loginRequest struct {
    Email    string `json:"email"`
    Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) error {
    if r.Method != http.MethodPost {
        return errBadRequest
    }
    var req loginRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        return errBadRequest
    }
    user, hash, err := s.getUserByEmail(req.Email)
    if err != nil {
        return errUnauthorized
    }
    if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
        return errUnauthorized
    }
    token, err := generateJWT(JWTClaims{UserID: user.ID, Role: user.Role, Exp: time.Now().Add(12 * time.Hour).Unix()})
    if err != nil {
        return err
    }
    return json.NewEncoder(w).Encode(map[string]string{"token": token})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) error {
    if r.Method != http.MethodGet {
        return errBadRequest
    }
    users, err := s.listUsers()
    if err != nil {
        return err
    }
    return json.NewEncoder(w).Encode(users)
}

func (s *Server) handleTeams(w http.ResponseWriter, r *http.Request) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    switch r.Method {
    case http.MethodGet:
        teams, err := s.listTeamsForUser(user.ID)
        if err != nil {
            return err
        }
        return json.NewEncoder(w).Encode(teams)
    case http.MethodPost:
        if user.Role != "manager" {
            return errForbidden
        }
        var req struct {
            TeamName string `json:"teamName"`
        }
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            return errBadRequest
        }
        if req.TeamName == "" {
            return errBadRequest
        }
        teamID := newID("team")
        now := time.Now().Format(time.RFC3339Nano)
        if _, err := s.db.Exec(`INSERT INTO teams (team_id, team_name, owner_id, created_at) VALUES (?, ?, ?, ?)`, teamID, req.TeamName, user.ID, now); err != nil {
            return err
        }
        if _, err := s.db.Exec(`INSERT INTO team_managers (team_id, user_id) VALUES (?, ?)`, teamID, user.ID); err != nil {
            return err
        }
        s.clearTeamCache(teamID)
        s.publishEvent(redisTeamChannel, map[string]string{"type": "TEAM_CREATED", "teamId": teamID, "creator": user.ID})
        return json.NewEncoder(w).Encode(map[string]string{"teamId": teamID})
    default:
        return errBadRequest
    }
}

func (s *Server) handleTeamsResource(w http.ResponseWriter, r *http.Request) error {
    path := strings.TrimPrefix(r.URL.Path, "/teams/")
    parts := strings.Split(strings.Trim(path, "/"), "/")
    if len(parts) < 1 {
        return errBadRequest
    }
    teamID := parts[0]
    user := r.Context().Value(authContextKey("user")).(*User)
    if user.Role != "manager" {
        return errForbidden
    }
    switch {
    case len(parts) == 1 && r.Method == http.MethodGet:
        return s.getTeamDetails(w, r, teamID)
    case len(parts) == 2 && parts[1] == "members" && r.Method == http.MethodPost:
        return s.addTeamMember(w, r, teamID)
    case len(parts) == 3 && parts[1] == "members" && r.Method == http.MethodDelete:
        return s.removeTeamMember(w, r, teamID, parts[2])
    case len(parts) == 2 && parts[1] == "managers" && r.Method == http.MethodPost:
        return s.addTeamManager(w, r, teamID)
    case len(parts) == 3 && parts[1] == "managers" && r.Method == http.MethodDelete:
        return s.removeTeamManager(w, r, teamID, parts[2])
    default:
        return errBadRequest
    }
}

func (s *Server) addTeamMember(w http.ResponseWriter, r *http.Request, teamID string) error {
    var req struct {
        UserID string `json:"userId"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        return errBadRequest
    }
    author := r.Context().Value(authContextKey("user")).(*User)
    if !s.isTeamManager(teamID, author.ID) {
        return errForbidden
    }
    if _, err := s.db.Exec(`INSERT INTO team_members (team_id, user_id) VALUES (?, ?)`, teamID, req.UserID); err != nil {
        return err
    }
    s.clearTeamCache(teamID)
    s.publishEvent(redisTeamChannel, map[string]string{"type": "MEMBER_ADDED", "teamId": teamID, "userId": req.UserID})
    return json.NewEncoder(w).Encode(map[string]string{"status": "member_added"})
}

func (s *Server) removeTeamMember(w http.ResponseWriter, r *http.Request, teamID, memberID string) error {
    author := r.Context().Value(authContextKey("user")).(*User)
    if !s.isTeamManager(teamID, author.ID) {
        return errForbidden
    }
    if _, err := s.db.Exec(`DELETE FROM team_members WHERE team_id = ? AND user_id = ?`, teamID, memberID); err != nil {
        return err
    }
    s.clearTeamCache(teamID)
    s.publishEvent(redisTeamChannel, map[string]string{"type": "MEMBER_REMOVED", "teamId": teamID, "userId": memberID})
    return json.NewEncoder(w).Encode(map[string]string{"status": "member_removed"})
}

func (s *Server) addTeamManager(w http.ResponseWriter, r *http.Request, teamID string) error {
    var req struct {
        UserID string `json:"userId"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        return errBadRequest
    }
    author := r.Context().Value(authContextKey("user")).(*User)
    if !s.isTeamOwner(teamID, author.ID) {
        return errForbidden
    }
    if _, err := s.db.Exec(`INSERT INTO team_managers (team_id, user_id) VALUES (?, ?)`, teamID, req.UserID); err != nil {
        return err
    }
    s.clearTeamCache(teamID)
    s.publishEvent(redisTeamChannel, map[string]string{"type": "MANAGER_ADDED", "teamId": teamID, "userId": req.UserID})
    return json.NewEncoder(w).Encode(map[string]string{"status": "manager_added"})
}

func (s *Server) removeTeamManager(w http.ResponseWriter, r *http.Request, teamID, managerID string) error {
    author := r.Context().Value(authContextKey("user")).(*User)
    if !s.isTeamOwner(teamID, author.ID) {
        return errForbidden
    }
    if _, err := s.db.Exec(`DELETE FROM team_managers WHERE team_id = ? AND user_id = ?`, teamID, managerID); err != nil {
        return err
    }
    s.clearTeamCache(teamID)
    s.publishEvent(redisTeamChannel, map[string]string{"type": "MANAGER_REMOVED", "teamId": teamID, "userId": managerID})
    return json.NewEncoder(w).Encode(map[string]string{"status": "manager_removed"})
}

func (s *Server) isTeamOwner(teamID, userID string) bool {
    var count int
    _ = s.db.QueryRow(`SELECT COUNT(1) FROM teams WHERE team_id = ? AND owner_id = ?`, teamID, userID).Scan(&count)
    return count > 0
}

func (s *Server) handleFolders(w http.ResponseWriter, r *http.Request) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    switch r.Method {
    case http.MethodGet:
        folders, err := s.listAccessibleFolders(user.ID)
        if err != nil {
            return err
        }
        return json.NewEncoder(w).Encode(folders)
    case http.MethodPost:
        var req struct {
            Name string `json:"name"`
        }
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            return errBadRequest
        }
        if req.Name == "" {
            return errBadRequest
        }
        folderID := newID("fld")
        now := time.Now().Format(time.RFC3339Nano)
        if _, err := s.db.Exec(`INSERT INTO folders (folder_id, owner_id, name, created_at) VALUES (?, ?, ?, ?)`, folderID, user.ID, req.Name, now); err != nil {
            return err
        }
        s.publishEvent(redisAssetChannel, map[string]string{"type": "FOLDER_CREATED", "folderId": folderID, "ownerId": user.ID})
        return json.NewEncoder(w).Encode(map[string]string{"folderId": folderID})
    default:
        return errBadRequest
    }
}

func (s *Server) handleFolderResource(w http.ResponseWriter, r *http.Request) error {
    path := strings.TrimPrefix(r.URL.Path, "/folders/")
    parts := strings.Split(strings.Trim(path, "/"), "/")
    if len(parts) == 2 && parts[1] == "notes" && r.Method == http.MethodPost {
        return s.handleCreateNote(w, r, parts[0])
    }
    if len(parts) == 1 {
        switch r.Method {
        case http.MethodPut:
            return s.updateFolder(w, r, parts[0])
        case http.MethodDelete:
            return s.deleteFolder(w, r, parts[0])
        default:
            return errBadRequest
        }
    }
    if len(parts) == 3 && parts[1] == "notes" && r.Method == http.MethodGet {
        return s.listNotesInFolder(w, r, parts[0])
    }
    return errBadRequest
}

func (s *Server) handleCreateNote(w http.ResponseWriter, r *http.Request, folderID string) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    allowed, access := s.hasFolderAccess(user.ID, folderID)
    if !allowed || access != "write" {
        return errForbidden
    }
    var req struct {
        Title   string `json:"title"`
        Content string `json:"content"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        return errBadRequest
    }
    if req.Title == "" || req.Content == "" {
        return errBadRequest
    }
    noteID := newID("note")
    now := time.Now().Format(time.RFC3339Nano)
    if _, err := s.db.Exec(`INSERT INTO notes (note_id, folder_id, title, content, created_at) VALUES (?, ?, ?, ?, ?)`, noteID, folderID, req.Title, req.Content, now); err != nil {
        return err
    }
    s.publishEvent(redisAssetChannel, map[string]string{"type": "NOTE_CREATED", "noteId": noteID, "folderId": folderID, "creatorId": user.ID})
    s.clearAssetCache(folderID)
    return json.NewEncoder(w).Encode(map[string]string{"noteId": noteID})
}

func (s *Server) handleShareFolder(w http.ResponseWriter, r *http.Request) error {
    folderID := strings.TrimPrefix(r.URL.Path, "/share/folders/")
    user := r.Context().Value(authContextKey("user")).(*User)
    if !s.userOwnsFolder(folderID, user.ID) {
        return errForbidden
    }
    switch r.Method {
    case http.MethodPost:
        var req struct {
            UserID string `json:"userId"`
            Access string `json:"access"`
        }
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            return errBadRequest
        }
        if req.Access != "read" && req.Access != "write" {
            return errBadRequest
        }
        shareID := newID("shr")
        now := time.Now().Format(time.RFC3339Nano)
        if _, err := s.db.Exec(`INSERT INTO shares (share_id, asset_type, asset_id, user_id, access_type, created_at) VALUES (?, ?, ?, ?, ?, ?)`, shareID, "folder", folderID, req.UserID, req.Access, now); err != nil {
            return err
        }
        s.publishEvent(redisAssetChannel, map[string]string{"type": "FOLDER_SHARED", "folderId": folderID, "sharedWith": req.UserID, "access": req.Access})
        s.clearAssetCache(folderID)
        return json.NewEncoder(w).Encode(map[string]string{"status": "folder_shared"})
    case http.MethodDelete:
        var req struct {
            UserID string `json:"userId"`
        }
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            return errBadRequest
        }
        if _, err := s.db.Exec(`DELETE FROM shares WHERE asset_type = 'folder' AND asset_id = ? AND user_id = ?`, folderID, req.UserID); err != nil {
            return err
        }
        s.publishEvent(redisAssetChannel, map[string]string{"type": "FOLDER_UNSHARED", "folderId": folderID, "sharedWith": req.UserID})
        s.clearAssetCache(folderID)
        return json.NewEncoder(w).Encode(map[string]string{"status": "folder_unshared"})
    default:
        return errBadRequest
    }
}

func (s *Server) handleShareNote(w http.ResponseWriter, r *http.Request) error {
    noteID := strings.TrimPrefix(r.URL.Path, "/share/notes/")
    user := r.Context().Value(authContextKey("user")).(*User)
    noteOwner, err := s.getNoteOwnerByID(noteID)
    if err != nil {
        return errNotFound
    }
    if noteOwner != user.ID {
        return errForbidden
    }
    switch r.Method {
    case http.MethodPost:
        var req struct {
            UserID string `json:"userId"`
            Access string `json:"access"`
        }
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            return errBadRequest
        }
        if req.Access != "read" && req.Access != "write" {
            return errBadRequest
        }
        shareID := newID("shr")
        now := time.Now().Format(time.RFC3339Nano)
        if _, err := s.db.Exec(`INSERT INTO shares (share_id, asset_type, asset_id, user_id, access_type, created_at) VALUES (?, ?, ?, ?, ?, ?)`, shareID, "note", noteID, req.UserID, req.Access, now); err != nil {
            return err
        }
        s.publishEvent(redisAssetChannel, map[string]string{"type": "NOTE_SHARED", "noteId": noteID, "sharedWith": req.UserID, "access": req.Access})
        s.clearAssetCache(noteID)
        return json.NewEncoder(w).Encode(map[string]string{"status": "note_shared"})
    case http.MethodDelete:
        var req struct {
            UserID string `json:"userId"`
        }
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            return errBadRequest
        }
        if _, err := s.db.Exec(`DELETE FROM shares WHERE asset_type = 'note' AND asset_id = ? AND user_id = ?`, noteID, req.UserID); err != nil {
            return err
        }
        s.publishEvent(redisAssetChannel, map[string]string{"type": "NOTE_UNSHARED", "noteId": noteID, "sharedWith": req.UserID})
        s.clearAssetCache(noteID)
        return json.NewEncoder(w).Encode(map[string]string{"status": "note_unshared"})
    default:
        return errBadRequest
    }
}

func (s *Server) handleNoteResource(w http.ResponseWriter, r *http.Request) error {
    noteID := strings.TrimPrefix(r.URL.Path, "/notes/")
    switch r.Method {
    case http.MethodGet:
        return s.getNoteDetails(w, r, noteID)
    case http.MethodPut:
        return s.updateNote(w, r, noteID)
    case http.MethodDelete:
        return s.deleteNote(w, r, noteID)
    default:
        return errBadRequest
    }
}

func (s *Server) getNoteDetails(w http.ResponseWriter, r *http.Request, noteID string) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    allowed, _ := s.hasNoteAccess(user.ID, noteID)
    if !allowed {
        return errForbidden
    }
    note, err := s.getNoteByID(noteID)
    if err != nil {
        return errNotFound
    }
    return json.NewEncoder(w).Encode(note)
}

func (s *Server) updateNote(w http.ResponseWriter, r *http.Request, noteID string) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    allowed, access := s.hasNoteAccess(user.ID, noteID)
    if !allowed || access != "write" {
        return errForbidden
    }
    var req struct {
        Title   string `json:"title"`
        Content string `json:"content"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        return errBadRequest
    }
    if req.Title == "" && req.Content == "" {
        return errBadRequest
    }
    note, err := s.getNoteByID(noteID)
    if err != nil {
        return errNotFound
    }
    if req.Title == "" {
        req.Title = note["title"]
    }
    if req.Content == "" {
        req.Content = note["content"]
    }
    if _, err := s.db.Exec(`UPDATE notes SET title = ?, content = ? WHERE note_id = ?`, req.Title, req.Content, noteID); err != nil {
        return err
    }
    s.publishEvent(redisAssetChannel, map[string]string{"type": "NOTE_UPDATED", "noteId": noteID})
    s.clearAssetCache(noteID)
    return json.NewEncoder(w).Encode(map[string]string{"status": "note_updated"})
}

func (s *Server) deleteNote(w http.ResponseWriter, r *http.Request, noteID string) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    allowed, access := s.hasNoteAccess(user.ID, noteID)
    if !allowed || access != "write" {
        return errForbidden
    }
    if _, err := s.db.Exec(`DELETE FROM notes WHERE note_id = ?`, noteID); err != nil {
        return err
    }
    s.publishEvent(redisAssetChannel, map[string]string{"type": "NOTE_DELETED", "noteId": noteID})
    s.clearAssetCache(noteID)
    return json.NewEncoder(w).Encode(map[string]string{"status": "note_deleted"})
}

func (s *Server) listNotesInFolder(w http.ResponseWriter, r *http.Request, folderID string) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    allowed, _ := s.hasFolderAccess(user.ID, folderID)
    if !allowed {
        return errForbidden
    }
    notes, err := s.notesForFolder(folderID)
    if err != nil {
        return err
    }
    return json.NewEncoder(w).Encode(notes)
}

func (s *Server) updateFolder(w http.ResponseWriter, r *http.Request, folderID string) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    if !s.userOwnsFolder(folderID, user.ID) {
        return errForbidden
    }
    var req struct {
        Name string `json:"name"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        return errBadRequest
    }
    if req.Name == "" {
        return errBadRequest
    }
    if _, err := s.db.Exec(`UPDATE folders SET name = ? WHERE folder_id = ?`, req.Name, folderID); err != nil {
        return err
    }
    s.publishEvent(redisAssetChannel, map[string]string{"type": "FOLDER_UPDATED", "folderId": folderID})
    s.clearAssetCache(folderID)
    return json.NewEncoder(w).Encode(map[string]string{"status": "folder_updated"})
}

func (s *Server) deleteFolder(w http.ResponseWriter, r *http.Request, folderID string) error {
    user := r.Context().Value(authContextKey("user")).(*User)
    if !s.userOwnsFolder(folderID, user.ID) {
        return errForbidden
    }
    if _, err := s.db.Exec(`DELETE FROM folders WHERE folder_id = ?`, folderID); err != nil {
        return err
    }
    s.publishEvent(redisAssetChannel, map[string]string{"type": "FOLDER_DELETED", "folderId": folderID})
    s.clearAssetCache(folderID)
    return json.NewEncoder(w).Encode(map[string]string{"status": "folder_deleted"})
}

func (s *Server) listAccessibleFolders(userID string) ([]map[string]string, error) {
    rows, err := s.db.Query(`SELECT folder_id, owner_id, name, created_at FROM folders WHERE owner_id = ? UNION SELECT f.folder_id, f.owner_id, f.name, f.created_at FROM folders f JOIN shares s ON s.asset_type = 'folder' AND s.asset_id = f.folder_id WHERE s.user_id = ? UNION SELECT f.folder_id, f.owner_id, f.name, f.created_at FROM folders f JOIN team_members tm ON f.owner_id = tm.user_id JOIN team_managers mgr ON tm.team_id = mgr.team_id WHERE mgr.user_id = ? ORDER BY created_at DESC`, userID, userID, userID)
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    folders := []map[string]string{}
    for rows.Next() {
        var id, owner, name, createdAt string
        if err := rows.Scan(&id, &owner, &name, &createdAt); err != nil {
            return nil, err
        }
        folders = append(folders, map[string]string{"folderId": id, "ownerId": owner, "name": name, "createdAt": createdAt})
    }
    return folders, nil
}

func (s *Server) hasFolderAccess(userID, folderID string) (bool, string) {
    var access string
    err := s.db.QueryRow(`SELECT access_type FROM shares WHERE asset_type = 'folder' AND asset_id = ? AND user_id = ?`, folderID, userID).Scan(&access)
    if err == nil {
        return true, access
    }
    owner := s.folderOwner(folderID)
    if s.managerHasTeamReadAccess(userID, owner) {
        return true, "read"
    }
    if s.userOwnsFolder(folderID, userID) {
        return true, "write"
    }
    return false, ""
}

func (s *Server) folderOwner(folderID string) string {
    var owner string
    _ = s.db.QueryRow(`SELECT owner_id FROM folders WHERE folder_id = ?`, folderID).Scan(&owner)
    return owner
}

func (s *Server) notesForFolder(folderID string) ([]map[string]string, error) {
    rows, err := s.db.Query(`SELECT note_id, title, content, created_at FROM notes WHERE folder_id = ? ORDER BY created_at DESC`, folderID)
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    notes := []map[string]string{}
    for rows.Next() {
        var id, title, content, createdAt string
        if err := rows.Scan(&id, &title, &content, &createdAt); err != nil {
            return nil, err
        }
        notes = append(notes, map[string]string{"noteId": id, "title": title, "content": content, "createdAt": createdAt})
    }
    return notes, nil
}

func (s *Server) getNoteByID(noteID string) (map[string]string, error) {
    row := s.db.QueryRow(`SELECT note_id, folder_id, title, content, created_at FROM notes WHERE note_id = ?`, noteID)
    var id, folderID, title, content, createdAt string
    if err := row.Scan(&id, &folderID, &title, &content, &createdAt); err != nil {
        return nil, err
    }
    return map[string]string{"noteId": id, "folderId": folderID, "title": title, "content": content, "createdAt": createdAt}, nil
}

type importSummary struct {
    Total   int `json:"total"`
    Created int `json:"created"`
    Failed  int `json:"failed"`
}

func (s *Server) importUsers(reader io.Reader) (*importSummary, error) {
    csvReader := csv.NewReader(reader)
    csvReader.TrimLeadingSpace = true
    rows, err := csvReader.ReadAll()
    if err != nil {
        return nil, err
    }
    if len(rows) > maxCSVRecords {
        return nil, errors.New("csv exceeds maximum record limit")
    }
    requests := make(chan []string, len(rows))
    results := make(chan bool, len(rows))
    for _, row := range rows {
        requests <- row
    }
    close(requests)

    var wg sync.WaitGroup
    for i := 0; i < importWorkerCount; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for row := range requests {
                if len(row) < 4 {
                    results <- false
                    continue
                }
                username := strings.TrimSpace(row[0])
                email := strings.TrimSpace(row[1])
                role := strings.TrimSpace(row[2])
                password := strings.TrimSpace(row[3])
                if username == "" || email == "" || password == "" || (role != "manager" && role != "member") {
                    results <- false
                    continue
                }
                passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
                if err != nil {
                    results <- false
                    continue
                }
                if _, err := s.db.Exec(`INSERT INTO users (user_id, username, email, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)`, newID("usr"), username, email, role, string(passwordHash), time.Now().Format(time.RFC3339Nano)); err != nil {
                    results <- false
                    continue
                }
                results <- true
            }
        }()
    }
    wg.Wait()
    close(results)

    summary := &importSummary{Total: len(rows)}
    for ok := range results {
        if ok {
            summary.Created++
        } else {
            summary.Failed++
        }
    }
    return summary, nil
}

func (s *Server) getUserByEmail(email string) (*User, string, error) {
    row := s.db.QueryRow(`SELECT user_id, username, email, role, password_hash, created_at FROM users WHERE email = ?`, email)
    var user User
    var hash string
    var createdAt string
    if err := row.Scan(&user.ID, &user.Username, &user.Email, &user.Role, &hash, &createdAt); err != nil {
        return nil, "", err
    }
    user.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
    return &user, hash, nil
}

func (s *Server) getUserByID(userID string) (*User, error) {
    row := s.db.QueryRow(`SELECT user_id, username, email, role, password_hash, created_at FROM users WHERE user_id = ?`, userID)
    var user User
    var hash string
    var createdAt string
    if err := row.Scan(&user.ID, &user.Username, &user.Email, &user.Role, &hash, &createdAt); err != nil {
        return nil, err
    }
    user.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
    return &user, nil
}

func (s *Server) listUsers() ([]User, error) {
    rows, err := s.db.Query(`SELECT user_id, username, email, role, created_at FROM users ORDER BY created_at DESC`)
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    users := []User{}
    for rows.Next() {
        var user User
        var createdAt string
        if err := rows.Scan(&user.ID, &user.Username, &user.Email, &user.Role, &createdAt); err != nil {
            return nil, err
        }
        user.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
        users = append(users, user)
    }
    return users, nil
}

type Team struct {
    ID        string   `json:"teamId"`
    Name      string   `json:"teamName"`
    OwnerID   string   `json:"ownerId"`
    Managers  []string `json:"managers"`
    Members   []string `json:"members"`
    CreatedAt string   `json:"createdAt"`
}

func (s *Server) listTeamsForUser(userID string) ([]Team, error) {
    rows, err := s.db.Query(`SELECT t.team_id, t.team_name, t.owner_id, t.created_at FROM teams t JOIN (SELECT team_id FROM team_members WHERE user_id = ? UNION SELECT team_id FROM team_managers WHERE user_id = ?) u ON t.team_id = u.team_id ORDER BY t.created_at DESC`, userID, userID)
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    teams := []Team{}
    for rows.Next() {
        var team Team
        if err := rows.Scan(&team.ID, &team.Name, &team.OwnerID, &team.CreatedAt); err != nil {
            return nil, err
        }
        team.Managers, _ = s.listTeamRoleIDs(team.ID, "team_managers")
        team.Members, _ = s.listTeamRoleIDs(team.ID, "team_members")
        teams = append(teams, team)
    }
    return teams, nil
}

func (s *Server) getTeamDetails(w http.ResponseWriter, r *http.Request, teamID string) error {
    var team Team
    err := s.db.QueryRow(`SELECT team_id, team_name, owner_id, created_at FROM teams WHERE team_id = ?`, teamID).Scan(&team.ID, &team.Name, &team.OwnerID, &team.CreatedAt)
    if err != nil {
        return errNotFound
    }
    team.Managers, _ = s.listTeamRoleIDs(teamID, "team_managers")
    team.Members, _ = s.listTeamRoleIDs(teamID, "team_members")
    return json.NewEncoder(w).Encode(team)
}

func (s *Server) listTeamRoleIDs(teamID, table string) ([]string, error) {
    rows, err := s.db.Query(fmt.Sprintf(`SELECT user_id FROM %s WHERE team_id = ?`, table), teamID)
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    ids := []string{}
    for rows.Next() {
        var id string
        if err := rows.Scan(&id); err != nil {
            return nil, err
        }
        ids = append(ids, id)
    }
    return ids, nil
}

func (s *Server) isTeamManager(teamID, userID string) bool {
    var count int
    _ = s.db.QueryRow(`SELECT COUNT(1) FROM team_managers WHERE team_id = ? AND user_id = ?`, teamID, userID).Scan(&count)
    return count > 0
}

func (s *Server) userOwnsFolder(folderID, userID string) bool {
    var owner string
    err := s.db.QueryRow(`SELECT owner_id FROM folders WHERE folder_id = ?`, folderID).Scan(&owner)
    return err == nil && owner == userID
}

func (s *Server) getNoteOwnerByID(noteID string) (string, error) {
    row := s.db.QueryRow(`SELECT owner_id FROM folders WHERE folder_id = (SELECT folder_id FROM notes WHERE note_id = ?)`, noteID)
    var owner string
    if err := row.Scan(&owner); err != nil {
        return "", err
    }
    return owner, nil
}

func (s *Server) hasNoteAccess(userID, noteID string) (bool, string) {
    // direct share
    var access string
    err := s.db.QueryRow(`SELECT access_type FROM shares WHERE asset_type = 'note' AND asset_id = ? AND user_id = ?`, noteID, userID).Scan(&access)
    if err == nil {
        return true, access
    }
    // inherited folder share
    err = s.db.QueryRow(`SELECT access_type FROM shares WHERE asset_type = 'folder' AND asset_id = (SELECT folder_id FROM notes WHERE note_id = ?) AND user_id = ?`, noteID, userID).Scan(&access)
    if err == nil {
        return true, access
    }
    // manager oversight on owner team
    owner, err := s.getNoteOwnerByID(noteID)
    if err != nil {
        return false, ""
    }
    if s.managerHasTeamReadAccess(userID, owner) {
        return true, "read"
    }
    return false, ""
}

func (s *Server) managerHasTeamReadAccess(managerID, ownerID string) bool {
    rows, err := s.db.Query(`SELECT tm.team_id FROM team_members tm JOIN team_managers mgr ON tm.team_id = mgr.team_id WHERE tm.user_id = ? AND mgr.user_id = ?`, ownerID, managerID)
    if err != nil {
        return false
    }
    defer rows.Close()
    return rows.Next()
}

func newID(prefix string) string {
    now := time.Now().UnixNano()
    random, _ := rand.Int(rand.Reader, big.NewInt(999999999))
    return fmt.Sprintf("%s_%d_%d", prefix, now, random.Int64())
}

func (s *Server) publishEvent(channel string, payload interface{}) {
    if s.redis == nil {
        return
    }
    data, err := json.Marshal(payload)
    if err != nil {
        return
    }
    _ = s.redis.Publish(s.ctx, channel, data).Err()
}

func (s *Server) startEventListener(ctx context.Context) {
    if s.redis == nil {
        return
    }
    sub := s.redis.Subscribe(ctx, redisTeamChannel, redisAssetChannel)
    defer sub.Close()
    ch := sub.Channel()
    for {
        select {
        case msg := <-ch:
            log.Printf("event [%s] %s", msg.Channel, msg.Payload)
        case <-ctx.Done():
            return
        }
    }
}

func (s *Server) clearTeamCache(teamID string) {
    if s.redis == nil {
        return
    }
    _ = s.redis.Del(s.ctx, cacheKey("team:members", teamID)).Err()
}

func (s *Server) clearAssetCache(assetID string) {
    if s.redis == nil {
        return
    }
    _ = s.redis.Del(s.ctx, cacheKey("asset:acl", assetID)).Err()
    _ = s.redis.Del(s.ctx, cacheKey("folder:meta", assetID)).Err()
}

func cacheKey(parts ...string) string {
    return strings.Join(parts, ":")
}

func (s *Server) getCachedTeamMembers(teamID string) ([]string, error) {
    if s.redis == nil {
        return nil, nil
    }
    key := cacheKey("team:members", teamID)
    data, err := s.redis.Get(s.ctx, key).Result()
    if err == redis.Nil {
        return nil, nil
    }
    if err != nil {
        return nil, err
    }
    var ids []string
    if err := json.Unmarshal([]byte(data), &ids); err != nil {
        return nil, err
    }
    return ids, nil
}

func (s *Server) setCachedTeamMembers(teamID string, ids []string) {
    if s.redis == nil {
        return
    }
    key := cacheKey("team:members", teamID)
    data, _ := json.Marshal(ids)
    _ = s.redis.Set(s.ctx, key, data, cacheTTL).Err()
}

func (s *Server) listTeamMemberIDs(teamID string) ([]string, error) {
    if cached, err := s.getCachedTeamMembers(teamID); err == nil && len(cached) > 0 {
        return cached, nil
    }
    rows, err := s.db.Query(`SELECT user_id FROM team_members WHERE team_id = ?`, teamID)
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    ids := []string{}
    for rows.Next() {
        var id string
        if err := rows.Scan(&id); err != nil {
            return nil, err
        }
        ids = append(ids, id)
    }
    s.setCachedTeamMembers(teamID, ids)
    return ids, nil
}

func (s *Server) teamsForUser(userID string) ([]string, error) {
    rows, err := s.db.Query(`SELECT team_id FROM team_members WHERE user_id = ? UNION SELECT team_id FROM team_managers WHERE user_id = ?`, userID, userID)
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    ids := []string{}
    for rows.Next() {
        var id string
        if err := rows.Scan(&id); err != nil {
            return nil, err
        }
        ids = append(ids, id)
    }
    return ids, nil
}
