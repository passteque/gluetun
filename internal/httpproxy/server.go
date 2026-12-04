package httpproxy

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"
)

type Server struct {
	address           string
	listeningAddress  string
	addressSet        chan struct{}
	handler           http.Handler
	logger            infoErrorer
	internalWG        *sync.WaitGroup
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
}

func New(ctx context.Context, address string, logger Logger,
	stealth, verbose bool, username, password string,
	readHeaderTimeout, readTimeout time.Duration,
) *Server {
	wg := &sync.WaitGroup{}
	return &Server{
		address:           address,
		addressSet:        make(chan struct{}),
		handler:           newHandler(ctx, wg, logger, stealth, verbose, username, password),
		logger:            logger,
		internalWG:        wg,
		readHeaderTimeout: readHeaderTimeout,
		readTimeout:       readTimeout,
	}
}

// GetAddress obtains the address the HTTP proxy server is listening on.
func (s *Server) GetAddress() string {
	<-s.addressSet
	return s.listeningAddress
}

func (s *Server) Run(ctx context.Context, errorCh chan<- error) {
	listenConfig := net.ListenConfig{}
	listener, err := listenConfig.Listen(ctx, "tcp", s.address)
	if err != nil {
		close(s.addressSet)
		if ctx.Err() == nil {
			errorCh <- err
		} else {
			errorCh <- nil
		}
		return
	}
	s.listeningAddress = listener.Addr().String()
	close(s.addressSet)

	server := http.Server{
		Addr:              s.listeningAddress,
		Handler:           s.handler,
		ReadHeaderTimeout: s.readHeaderTimeout,
		ReadTimeout:       s.readTimeout,
	}
	go func() { //nolint:gosec
		<-ctx.Done()
		const shutdownGraceDuration = 100 * time.Millisecond
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGraceDuration)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			s.logger.Error("failed shutting down: " + err.Error())
		}
	}()
	s.logger.Info("listening on " + s.listeningAddress)
	err = server.Serve(listener)
	s.internalWG.Wait()
	if err != nil && ctx.Err() == nil {
		errorCh <- err
	} else {
		errorCh <- nil
	}
}
