package main

//go:generate mockgen -destination=mocks_goservices_test.go -package=$GOPACKAGE github.com/qdm12/goservices Stopper
//go:generate mockgen -destination=mocks_local_test.go -package=$GOPACKAGE -source interfaces_local.go
