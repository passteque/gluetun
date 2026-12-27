package dns

//go:generate mockgen -destination=mocks_test.go -package=$GOPACKAGE . Logger
//go:generate mockgen -destination=mocks_server_test.go -package=$GOPACKAGE github.com/qdm12/dns/v2/pkg/server Dialer
