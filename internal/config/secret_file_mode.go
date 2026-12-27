package config

import (
	"io/fs"
	"os"
	"runtime"
	"strings"
)

// secretFileVariables name the files that hold a secret or a private key.
var secretFileVariables = []string{
	"MANAGED_BRIDGE_TOKEN_FILE",
	"METRICS_BEARER_TOKEN_FILE",
	"FIELD_ENCRYPTION_KEY_FILE",
	"FIELD_ENCRYPTION_KEY_PREVIOUS_FILE",
	"TLS_KEY_FILE",
}

// ExposedSecretFilesWarning is the startup warning while a secret file is open
// to every user of the host, naming the variables (never the path or the
// content); empty when none is. Group access is not reported: an orchestrator
// commonly grants a mounted secret to the container through its group.
func ExposedSecretFilesWarning() string {
	var exposed []string
	for _, name := range secretFileVariables {
		path := strings.TrimSpace(os.Getenv(name))
		if path == "" {
			continue
		}
		info, err := os.Stat(path) // #nosec G304 G703 -- the path is the operator's own deployment setting, never request input
		if err == nil && openToEveryUser(runtime.GOOS, info.Mode()) {
			exposed = append(exposed, name)
		}
	}
	if len(exposed) == 0 {
		return ""
	}
	return "the file named by " + strings.Join(exposed, ", ") + " is accessible to every user; restrict it to the server's user (chmod 0400)"
}

func openToEveryUser(goos string, mode fs.FileMode) bool {
	return goos != "windows" && mode.Perm()&0o007 != 0
}
