package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// buildProxy constructs a reverse proxy for one route.
// buildTransport clones the default transport and sizes the connection pool
// (the default caps idle conns per host at 2, causing churn under load). A TLS
// client config is attached only when needed: skipVerify disables backend cert
// verification; serverName sets the SNI verified against the backend cert.
func buildTransport(maxConns int, skipVerify bool, serverName string) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if maxConns > 0 {
		tr.MaxConnsPerHost = maxConns
		tr.MaxIdleConnsPerHost = maxConns
	} else {
		tr.MaxIdleConnsPerHost = 100
	}
	if skipVerify || serverName != "" {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: skipVerify}
		if !skipVerify && serverName != "" {
			tr.TLSClientConfig.ServerName = serverName
		}
	}
	return tr
}

func buildProxy(r Route) (*httputil.ReverseProxy, error) {
	target, err := url.Parse(r.Target)
	if err != nil {
		return nil, err
	}
	root := r.IsRoot()
	prefix := "/" + r.Prefix
	if root {
		prefix = "/" // root mapping: nothing to strip, path is forwarded as-is
	}

	tr := buildTransport(r.MaxConcurrent, false, "")
	rp := &httputil.ReverseProxy{
		Transport: tr,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host

			path := req.URL.Path
			if r.StripPrefix && !root {
				path = strings.TrimPrefix(path, prefix)
				if path == "" {
					path = "/"
				}
			}
			req.URL.Path = singleJoiningSlash(target.Path, path)
			req.URL.RawPath = "" // let net/http re-encode from Path

			// backends that match by virtual host need the right Host
			req.Host = target.Host

			// forwarding headers so the backend knows the real external request
			if _, ok := req.Header["X-Forwarded-Host"]; !ok {
				req.Header.Set("X-Forwarded-Host", req.Header.Get("Host"))
			}
			if root {
				req.Header.Del("X-Forwarded-Prefix") // served at the root: no prefix
			} else {
				req.Header.Set("X-Forwarded-Prefix", prefix)
			}
			// X-Forwarded-For is appended automatically by ReverseProxy; add Proto here
			if req.TLS != nil {
				req.Header.Set("X-Forwarded-Proto", "https")
			} else {
				req.Header.Set("X-Forwarded-Proto", "http")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, e error) {
			log.Printf("proxy error [%s -> %s]: %v", prefix, target, e)
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, "502 Bad Gateway: backend %s is unreachable (%v)", target.Host, e)
		},
	}
	return rp, nil
}

// buildTerminateProxy constructs a reverse proxy for a terminate-mode (manage-cert)
// domain forward: inproxy has already terminated TLS, this proxies to the backend.
// The backend can be http or https (BackendTLS), and https verification can be
// skipped for self-signed internal services. The client's Host is preserved so
// the backend's own vhost logic and generated links stay correct.
func buildTerminateProxy(host string, f PortForward) (*httputil.ReverseProxy, error) {
	scheme := "http"
	if f.BackendTLS {
		scheme = "https"
	}
	target, err := url.Parse(scheme + "://" + f.Target)
	if err != nil {
		return nil, err
	}
	sn := ""
	if f.BackendTLS && !f.SkipVerify {
		sn = target.Hostname()
	}
	tr := buildTransport(0, f.BackendTLS && f.SkipVerify, sn)
	rp := &httputil.ReverseProxy{
		Transport: tr,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = singleJoiningSlash(target.Path, req.URL.Path)
			req.URL.RawPath = ""
			// keep req.Host as the public hostname (do not overwrite it)
			if _, ok := req.Header["X-Forwarded-Host"]; !ok {
				req.Header.Set("X-Forwarded-Host", req.Host)
			}
			req.Header.Set("X-Forwarded-Proto", "https")
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, e error) {
			log.Printf("domain proxy error [%s -> %s]: %v", host, target, e)
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, "502 Bad Gateway: backend %s is unreachable (%v)", target.Host, e)
		},
	}
	return rp, nil
}

// serve proxies a terminate-mode request matched by hostname.
func (c *compiledPF) serve(w http.ResponseWriter, r *http.Request) {
	c.proxy.ServeHTTP(w, r)
}

// serve forwards the request, enforcing the route's concurrency limit if set.
// When the limit is reached, the request waits for a slot; if the client
// disconnects while waiting it gives up its place rather than piling up.
func (c *compiledRoute) serve(w http.ResponseWriter, r *http.Request) {
	if c.limiter != nil {
		select {
		case c.limiter <- struct{}{}:
			defer func() { <-c.limiter }()
		case <-r.Context().Done():
			http.Error(w, "503 Service Unavailable: request cancelled while waiting for a free slot", http.StatusServiceUnavailable)
			return
		}
	}
	c.proxy.ServeHTTP(w, r)
}

// singleJoiningSlash joins two path segments with exactly one slash.
func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		if a == "" {
			return b
		}
		return a + "/" + b
	}
	return a + b
}
