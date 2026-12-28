package alpine

type Alpine struct {
	alpineReleasePath string
	passwdPath        string
}

func New() *Alpine {
	return &Alpine{
		alpineReleasePath: "/etc/alpine-release",
		passwdPath:        "/etc/passwd",
	}
}
