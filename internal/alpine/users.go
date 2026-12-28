package alpine

import (
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// CreateUser creates a user in Alpine with the given UID and GID,
// and returns the username to use for the given UID, which is either
// the given username or the username of an existing user with this UID.
func (a *Alpine) CreateUser(username string, uid, gid int) (createdUsername string, err error) {
	passwdData, err := os.ReadFile(a.passwdPath)
	if err != nil {
		return "", fmt.Errorf("reading passwd file: %w", err)
	}

	var existingUsername string
	var existingUsernameID string
	for _, line := range strings.Split(string(passwdData), "\n") {
		if line == "" {
			continue
		}

		fields := strings.Split(line, ":")
		if len(fields) < 4 { //nolint:mnd
			continue
		}

		lineUID, err := strconv.Atoi(fields[2])
		switch {
		case err != nil:
			continue
		case lineUID == uid:
			return fields[0], nil
		case fields[0] == username:
			existingUsername = fields[0]
			existingUsernameID = fields[2]
		}
	}

	if existingUsername != "" {
		return "", fmt.Errorf("user already exists: with name %s for ID %s instead of %d",
			existingUsername, existingUsernameID, uid)
	}

	const permission = fs.FileMode(0o644)
	file, err := os.OpenFile(a.passwdPath, os.O_APPEND|os.O_WRONLY, permission)
	if err != nil {
		return "", err
	}
	// The GID must be set, otherwise the Go os/user package ignores
	// the line, and the user would be appended again on the next start.
	s := fmt.Sprintf("%s:x:%d:%d::/dev/null:/sbin/nologin\n", username, uid, gid)
	_, err = file.WriteString(s)
	if err != nil {
		_ = file.Close()
		return "", err
	}

	return username, file.Close()
}
