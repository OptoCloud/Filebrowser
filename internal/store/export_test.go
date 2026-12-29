package store

import "github.com/jackc/pgx/v5/pgxpool"

// Pool gives the tests of this package the store's connections, for what
// they have to do beside it: hold a lock, or look at a row as it is.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }
