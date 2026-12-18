package fakes

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Redis is a fake Redis server that understands AUTH, INCR and EXPIRE, enough for the
// gateway's shared call limit.
type Redis struct {
	Addr               string
	username, password string // what AUTH must carry, when password is set

	mu     sync.Mutex
	counts map[string]int64
	ttls   map[string]string
	conns  int
	fail   bool          // answer every command with an error
	delay  time.Duration // wait before each reply
	ln     net.Listener
}

// NewRedis starts a fake server on a loopback port. With a password, commands need AUTH
// with it, and with username too if that is set.
func NewRedis(username, password string) (*Redis, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &Redis{Addr: ln.Addr().String(), username: username, password: password, counts: map[string]int64{}, ttls: map[string]string{}, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns++
			r.mu.Unlock()
			go r.serve(c)
		}
	}()
	return r, nil
}

// Close stops listening.
func (r *Redis) Close() { _ = r.ln.Close() }

// SetFail makes every command answer with an error.
func (r *Redis) SetFail(v bool) { r.mu.Lock(); r.fail = v; r.mu.Unlock() }

// SetDelay delays every reply.
func (r *Redis) SetDelay(d time.Duration) { r.mu.Lock(); r.delay = d; r.mu.Unlock() }

// Conns counts the connections accepted.
func (r *Redis) Conns() int { r.mu.Lock(); defer r.mu.Unlock(); return r.conns }

// Keys returns each counter key with its count and the TTL last set on it.
func (r *Redis) Keys() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]string{}
	for k, n := range r.counts {
		out[k] = strconv.FormatInt(n, 10) + " ttl " + r.ttls[k]
	}
	return out
}

func (r *Redis) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	authed := r.password == ""
	for {
		args, err := readCommand(br)
		if err != nil {
			return
		}
		r.mu.Lock()
		delay, fail := r.delay, r.fail
		r.mu.Unlock()
		time.Sleep(delay)
		var reply string
		switch cmd := strings.ToUpper(args[0]); {
		case fail:
			reply = "-ERR injected failure\r\n"
		case cmd == "AUTH":
			user, pass := "default", args[len(args)-1]
			if len(args) == 3 {
				user = args[1]
			}
			authed = pass == r.password && (r.username == "" && user == "default" || user == r.username)
			reply = "+OK\r\n"
			if !authed {
				reply = "-WRONGPASS invalid username-password pair or user is disabled. " + pass + "\r\n"
			}
		case !authed:
			reply = "-NOAUTH Authentication required.\r\n"
		case cmd == "INCR" && len(args) == 2:
			r.mu.Lock()
			r.counts[args[1]]++
			reply = ":" + strconv.FormatInt(r.counts[args[1]], 10) + "\r\n"
			r.mu.Unlock()
		case cmd == "EXPIRE" && len(args) == 3:
			r.mu.Lock()
			r.ttls[args[1]] = args[2]
			r.mu.Unlock()
			reply = ":1\r\n"
		default:
			reply = "-ERR unknown command\r\n"
		}
		if _, err := c.Write([]byte(reply)); err != nil {
			return
		}
	}
}

// readCommand reads one RESP array of bulk strings.
func readCommand(br *bufio.Reader) ([]string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
	if err != nil || n < 1 {
		return nil, net.ErrClosed
	}
	args := make([]string, n)
	for i := range args {
		h, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(h, "$")))
		if err != nil || size < 0 {
			return nil, net.ErrClosed
		}
		b := make([]byte, size+2)
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, err
		}
		args[i] = string(b[:size])
	}
	return args, nil
}
