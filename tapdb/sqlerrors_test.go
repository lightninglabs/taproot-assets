package tapdb

import (
	"fmt"
	"testing"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// TestMapPostgresError tests that errors of the postgres driver are mapped to
// their database agnostic counterparts, so that transactions failing with a
// serialization or deadlock error are retried.
func TestMapPostgresError(t *testing.T) {
	t.Parallel()

	wrap := func(code string) error {
		return fmt.Errorf("unable to insert asset: %w",
			&pgconn.PgError{Code: code})
	}

	err := MapSQLError(wrap(pgerrcode.SerializationFailure))
	require.True(t, IsSerializationError(err))
	require.True(t, IsSerializationOrDeadlockError(err))

	err = MapSQLError(wrap(pgerrcode.DeadlockDetected))
	require.True(t, IsDeadlockError(err))
	require.True(t, IsSerializationOrDeadlockError(err))

	var uniqueErr *ErrSqlUniqueConstraintViolation
	err = MapSQLError(wrap(pgerrcode.UniqueViolation))
	require.ErrorAs(t, err, &uniqueErr)

	err = MapSQLError(wrap(pgerrcode.UndefinedTable))
	require.True(t, IsSchemaError(err))
}
