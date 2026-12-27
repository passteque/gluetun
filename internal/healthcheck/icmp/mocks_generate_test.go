package icmp

//go:generate mockgen -destination=mocks_test.go -package=$GOPACKAGE . Logger
//go:generate mockgen -destination=mocks_net_test.go -package=$GOPACKAGE net PacketConn
