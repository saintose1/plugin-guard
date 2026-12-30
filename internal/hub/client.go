package hub

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const challengeHeader = "X-PluginGuard-Challenge"

func proof(token, challenge string) string {
	m := hmac.New(sha256.New, []byte(token))
	io.WriteString(m, "PluginGuard Hub v1:"+challenge)
	return hex.EncodeToString(m.Sum(nil))
}

// Client verifies the peer on the very connection that will carry the bearer,
// including replacement connections after a Hub restart.
func Client(token string) *http.Client {
	tr := &http.Transport{ResponseHeaderTimeout: 2 * time.Minute, IdleConnTimeout: 30 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if canonical, _, err := Address(addr); err != nil || canonical != addr {
			return nil, errors.New("invalid Hub address")
		}
		nonce := make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		challenge := hex.EncodeToString(nonce)
		req, err := http.NewRequestWithContext(ctx, "HEAD", "http://"+addr+"/", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set(challengeHeader, challenge)
		conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				conn.Close()
			}
		}()
		if err = conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			return nil, err
		}
		if err = req.Write(conn); err != nil {
			return nil, err
		}
		br := bufio.NewReader(io.LimitReader(conn, 32768))
		res, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		res.Body.Close()
		if res.StatusCode != 200 || res.Close || br.Buffered() != 0 || !hmac.Equal([]byte(res.Header.Get("X-PluginGuard-Proof")), []byte(proof(token, challenge))) {
			err = errors.New("listener is not the expected PluginGuard Hub")
			return nil, err
		}
		if err = conn.SetDeadline(time.Time{}); err != nil {
			return nil, err
		}
		return conn, nil
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
