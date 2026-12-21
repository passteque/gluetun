package privateinternetaccess

//go:generate mockgen -destination=mocks_test.go -package=$GOPACKAGE . RestrictedNetClient
//go:generate mockgen -destination=mocks_common_test.go -package=$GOPACKAGE github.com/qdm12/gluetun/internal/provider/common Storage,Warner
