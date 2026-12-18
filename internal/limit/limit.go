// Package limit counts each user's calls per minute in Redis or Valkey, so every replica
// of the gateway shares one limit. It speaks just enough RESP2 for AUTH, INCR and EXPIRE.
package limit

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Redis counts calls over one connection. Calls take turns on it; each call, including its
// wait for a turn, a reconnect and AUTH, ends by Timeout. After a failure the store is
// skipped for Backoff, so an outage costs one timeout, not one per call.
type Redis struct {
	Addr, Username, Password, Prefix string
	TLS                              bool
	Timeout, Backoff                 time.Duration

	once  sync.Once
	turn  chan struct{} // holds one token: the connection's turn
	conn  net.Conn
	r     *bufio.Reader
	until time.Time // skip the store until then
}

// ErrSkipped is returned while the store is backing off after a failure, and ErrBusy when
// other calls held the connection until the deadline.
var (
	ErrSkipped = errors.New("limit store: backing off after an error")
	ErrBusy    = errors.New("limit store: busy")
)

// Count adds a call for user in the current minute and returns the minute's count.
func (s *Redis) Count(user string) (int64, error) {
	s.once.Do(func() { s.turn = make(chan struct{}, 1) })
	wait := time.NewTimer(s.Timeout)
	defer wait.Stop()
	deadline := time.Now().Add(s.Timeout)
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-wait.C:
		return 0, ErrBusy
	}
	now := time.Now()
	if now.Before(s.until) {
		return 0, ErrSkipped
	}
	n, err := s.count(user, now, deadline)
	if err != nil {
		if s.conn != nil {
			_ = s.conn.Close()
			s.conn = nil
		}
		s.until = now.Add(s.Backoff)
	}
	return n, err
}

func (s *Redis) count(user string, now, deadline time.Time) (int64, error) {
	if s.conn == nil {
		if err := s.dial(deadline); err != nil {
			return 0, err
		}
	}
	_ = s.conn.SetDeadline(deadline)
	key := s.Prefix + "limit:" + user + ":" + strconv.FormatInt(now.Unix()/60, 10)
	// The key outlives its minute by one more, then expires; both commands in one write.
	if _, err := s.conn.Write(append(command("INCR", key), command("EXPIRE", key, "120")...)); err != nil {
		return 0, err
	}
	n, err := s.reply()
	if _, err2 := s.reply(); err == nil {
		err = err2
	}
	return n, err
}

func (s *Redis) dial(deadline time.Time) error {
	d := &net.Dialer{Deadline: deadline}
	var c net.Conn
	var err error
	if s.TLS {
		host, _, _ := net.SplitHostPort(s.Addr)
		c, err = tls.DialWithDialer(d, "tcp", s.Addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		c, err = d.Dial("tcp", s.Addr)
	}
	if err != nil {
		return err
	}
	s.conn, s.r = c, bufio.NewReader(c)
	if s.Password == "" {
		return nil
	}
	auth := []string{"AUTH", s.Password}
	if s.Username != "" {
		auth = []string{"AUTH", s.Username, s.Password}
	}
	_ = c.SetDeadline(deadline)
	if _, err = c.Write(command(auth...)); err == nil {
		_, err = s.reply()
	}
	return err
}

// command encodes args as a RESP array of bulk strings, so any user name is safe in a key.
func command(args ...string) []byte {
	b := []byte("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		b = append(b, "$"+strconv.Itoa(len(a))+"\r\n"+a+"\r\n"...)
	}
	return b
}

// reply reads one simple reply. An error reply keeps only its code (such as WRONGPASS),
// so nothing the server echoes reaches a log.
func (s *Redis) reply() (int64, error) {
	line, err := s.r.ReadString('\n')
	if err != nil {
		return 0, err
	}
	line = strings.TrimRight(line, "\r\n")
	switch {
	case strings.HasPrefix(line, ":"):
		return strconv.ParseInt(line[1:], 10, 64)
	case strings.HasPrefix(line, "+"):
		return 0, nil
	case strings.HasPrefix(line, "-"):
		code, _, _ := strings.Cut(line[1:], " ")
		return 0, fmt.Errorf("limit store: %s", code)
	}
	return 0, errors.New("limit store: unexpected reply")
}
