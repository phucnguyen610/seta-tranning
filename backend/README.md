# Microservices Challenge Backend

A Go backend prototype for User, Team, and Asset Management with Redis-based event streaming and caching.

## Run locally

1. Open a terminal inside `backend`
2. Run `go mod tidy`
3. Run `go run main.go`
4. Access the app at `http://localhost:8080`

## Docker

1. `docker compose up --build`
2. App is available on `http://localhost:8080`

## Main endpoints

### Authentication
- `POST /register` — register user with `username`, `email`, `role`, `password`
- `POST /login` — login with `email`, `password`

### Users
- `GET /users` — list all users

### Teams
- `GET /teams` — list teams for current user
- `POST /teams` — create a team (manager only)
- `GET /teams/{teamId}` — get team details and membership
- `POST /teams/{teamId}/members` — add a team member
- `DELETE /teams/{teamId}/members/{userId}` — remove a team member
- `POST /teams/{teamId}/managers` — add a manager (team owner only)
- `DELETE /teams/{teamId}/managers/{userId}` — remove a manager (team owner only)

### Folders and notes
- `GET /folders` — list accessible folders
- `POST /folders` — create a folder
- `PUT /folders/{folderId}` — rename a folder (owner only)
- `DELETE /folders/{folderId}` — delete a folder (owner only)
- `POST /folders/{folderId}/notes` — create a note inside a folder (write access required)
- `GET /folders/{folderId}/notes` — list notes inside a folder
- `GET /notes/{noteId}` — get note details
- `PUT /notes/{noteId}` — update a note (write access required)
- `DELETE /notes/{noteId}` — delete a note (write access required)

### Sharing
- `POST /share/folders/{folderId}` — share folder with `userId` and `access` (`read` or `write`)
- `DELETE /share/folders/{folderId}` — revoke folder share for a user
- `POST /share/notes/{noteId}` — share note with `userId` and `access`
- `DELETE /share/notes/{noteId}` — revoke note share for a user

### Import
- `POST /import-users` — upload CSV file as `file`; columns are `username,email,role,password`

## Architecture notes

- SQLite database for fast local development and relational modeling.
- Redis for caching team membership and asset ACLs, plus pub/sub topics `team.activity` and `asset.changes`.
- JWT-based auth with secure password hashing using bcrypt.
- Clean domain separation inside a single service via handlers, authorization middleware, storage access, and event publishing.
- Concurrent CSV import with a worker pool to support scalable bulk user ingestion.
