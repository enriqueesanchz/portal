package connect

import "testing"

func TestAgreedLanes(t *testing.T) {
	for _, c := range []struct{ a, b, want int }{
		{1, 8, 1}, {8, 1, 1}, {0, 8, 1}, {2, 8, 2}, {8, 3, 3}, {16, 16, 16}, {99, 16, 16},
	} {
		if got := agreedLanes(laneFlags(c.a), laneFlags(c.b)|flagConfirm); got != c.want {
			t.Errorf("%d and %d lanes: got %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
