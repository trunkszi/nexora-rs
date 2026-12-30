// One side of a TLS 1.3 session on the loopback interface, driven by crypto/tls.
//
// The client sends a payload and expects it back. The server returns the payload and then waits for close_notify.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const timeout = 15 * time.Second

type options struct {
	port                                     int
	serverName, ca, cert, key, alpn, payload string
}

type report struct {
	Version          string `json:"version"`
	Cipher           string `json:"cipher"`
	ALPN             string `json:"alpn"`
	PeerCertificates int    `json:"peer_certificates"`
	Received         int    `json:"received"`
}

func parse(arguments []string) (options, error) {
	var o options
	flags := flag.NewFlagSet("go_tls_peer", flag.ContinueOnError)
	flags.IntVar(&o.port, "port", 0, "port of the server")
	flags.StringVar(&o.serverName, "server-name", "", "expected name of the server")
	flags.StringVar(&o.ca, "ca", "", "trust anchor, which also makes a server require client certificates")
	flags.StringVar(&o.cert, "cert", "", "certificate")
	flags.StringVar(&o.key, "key", "", "private key")
	flags.StringVar(&o.alpn, "alpn", "", "application protocol")
	flags.StringVar(&o.payload, "payload", "", "file with the bytes to exchange")
	return o, flags.Parse(arguments)
}

func configure(o options) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{o.alpn}, ServerName: o.serverName}
	if o.cert != "" {
		pair, err := tls.LoadX509KeyPair(o.cert, o.key)
		if err != nil {
			return nil, err
		}
		config.Certificates = []tls.Certificate{pair}
	}
	if o.ca != "" {
		pem, err := os.ReadFile(o.ca)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no CA certificate")
		}
		config.RootCAs, config.ClientCAs = pool, pool
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return config, nil
}

func connect(port int, config *tls.Config) (*tls.Conn, error) {
	raw, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), timeout)
	if err != nil {
		return nil, err
	}
	return tls.Client(raw, config), nil
}

func accept(config *tls.Config) (*tls.Conn, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	raw, err := listener.Accept()
	if err != nil {
		return nil, err
	}
	return tls.Server(raw, config), nil
}

func receive(conn *tls.Conn, payload []byte) error {
	received := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, received); err != nil {
		return err
	}
	if !bytes.Equal(received, payload) {
		return errors.New("the payload changed in transit")
	}
	return nil
}

func exchange(client bool, conn *tls.Conn, payload []byte) error {
	if client {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
		return receive(conn, payload)
	}
	if err := receive(conn, payload); err != nil {
		return err
	}
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	// A TCP connection that ends without close_notify is an unexpected EOF.
	rest, err := io.ReadAll(conn)
	if err == nil && len(rest) != 0 {
		err = fmt.Errorf("%d unexpected bytes", len(rest))
	}
	return err
}

func run() error {
	if len(os.Args) < 2 || (os.Args[1] != "client" && os.Args[1] != "server") {
		return errors.New("the first argument is client or server")
	}
	client := os.Args[1] == "client"
	o, err := parse(os.Args[2:])
	if err != nil {
		return err
	}
	config, err := configure(o)
	if err != nil {
		return err
	}
	payload, err := os.ReadFile(o.payload)
	if err != nil {
		return err
	}
	var conn *tls.Conn
	if client {
		conn, err = connect(o.port, config)
	} else {
		conn, err = accept(config)
	}
	if err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if err := exchange(client, conn, payload); err != nil {
		return err
	}
	state := conn.ConnectionState()
	if err := conn.Close(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report{
		Version:          tls.VersionName(state.Version),
		Cipher:           tls.CipherSuiteName(state.CipherSuite),
		ALPN:             state.NegotiatedProtocol,
		PeerCertificates: len(state.PeerCertificates),
		Received:         len(payload),
	})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
