package openvpn

//go:generate mockgen -destination=mocks_test.go -package=$GOPACKAGE . CmdStarter,Logger
