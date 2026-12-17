package server

import (
	"net/http"
)

type RouteInfo struct {
	Pattern string
	Level   Level
}

type Level int

const (
	Authed Level = iota
	Public
	Admin
)

type routeOpt func(*routeSpec)

type routeSpec struct {
	level           Level
	allowRestricted bool
	noBodyLimit     bool
	// passwordChange marks what a user who must first replace a password
	// chosen for them may still do (see User.MustChangePassword).
	passwordChange bool
	// tokenCap is the capability an API token needs to use the route; with
	// none, the route does not take API tokens at all.
	tokenCap string
}

func public() routeOpt         { return func(r *routeSpec) { r.level = Public } }
func adminOnly() routeOpt      { return func(r *routeSpec) { r.level = Admin } }
func restricted() routeOpt     { return func(r *routeSpec) { r.allowRestricted = true } }
func passwordChange() routeOpt { return func(r *routeSpec) { r.passwordChange = true } }
func noBodyLimit() routeOpt    { return func(r *routeSpec) { r.noBodyLimit = true } }

const maxBody = 1 << 20

// handle registers an app-origin route. Routes require a full session unless
// options say otherwise: deny by default.
func (s *Server) handle(pattern string, h http.HandlerFunc, opts ...routeOpt) {
	var spec routeSpec
	for _, o := range opts {
		o(&spec)
	}
	s.Routes = append(s.Routes, RouteInfo{Pattern: pattern, Level: spec.level})
	s.appMux.Handle(pattern, s.guard(spec, h))
}
