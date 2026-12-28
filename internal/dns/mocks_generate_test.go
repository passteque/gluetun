package dns

//go:generate mockgen -destination=mocks_test.go -package=$GOPACKAGE . Logger,PortRedirector
//go:generate mockgen -destination=mocks_server_test.go -package=$GOPACKAGE github.com/qdm12/dns/v2/pkg/server Dialer
//go:generate mockgen -destination=mocks_local_test.go -package $GOPACKAGE -source=interfaces_local.go
