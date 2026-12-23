package vpn

//go:generate mockgen -destination=netlinker_mock_test.go -package vpn . NetLinker

//go:generate mockgen -destination=mocks_test.go -package=$GOPACKAGE . Providers
