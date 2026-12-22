package fn

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnumerate(t *testing.T) {
	t.Parallel()

	t.Run("visits all elements in order", func(t *testing.T) {
		items := []string{"a", "b", "c"}
		var gotIdx []int
		var gotVal []string

		Enumerate(items, func(i int, v string) {
			gotIdx = append(gotIdx, i)
			gotVal = append(gotVal, v)
		})

		require.Equal(t, []int{0, 1, 2}, gotIdx)
		require.Equal(t, []string{"a", "b", "c"}, gotVal)
	})

	t.Run("single element slice", func(t *testing.T) {
		var called int
		Enumerate([]int{42}, func(i int, v int) {
			called++
			require.Equal(t, 0, i)
			require.Equal(t, 42, v)
		})
		require.Equal(t, 1, called)
	})

	t.Run("empty slice", func(t *testing.T) {
		var called int
		Enumerate([]int{}, func(int, int) {
			called++
		})
		require.Equal(t, 0, called)
	})
}
