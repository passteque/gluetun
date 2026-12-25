package natpmp

//go:generate mockgen -destination=mocks_local_test.go -package=$GOPACKAGE -source interfaces_local.go
//go:generate mockgen -destination=mocks_utils_test.go -package=$GOPACKAGE github.com/qdm12/gluetun/internal/provider/utils Logger
