package main

type errorLogger interface {
	Error(s string)
}
