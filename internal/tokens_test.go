package internal

import (
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReplaceKey(t *testing.T) {
	key := replaceKey("zepp/xiaomi:alex@gmail.com")
	require.Equal(t, "zepp/xiaomi:alex@gmail.com", key)

	key = replaceKey("xiaomi:alex@gmail.com")
	require.Equal(t, "xiaomi:alex@gmail.com", key)

	key = replaceKey("mifitness:alex@gmail.com")
	require.Equal(t, "xiaomi:alex@gmail.com", key)

	key = replaceKey("xiaomihome:alex@gmail.com")
	require.Equal(t, "xiaomi:alex@gmail.com", key)
}

func TestTokensFromAnotherInstance(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Cleanup(func() { tokens = map[string]string{} })

	SaveToken("zepp/xiaomi:user", "1")

	if runtime.GOOS != "windows" { // Windows doesn't have these permissions
		info, err := os.Stat(tokensName)
		require.NoError(t, err)
		require.Zero(t, info.Mode().Perm()&0077)
	}

	// another app instance adds its token
	data := `{"zepp/xiaomi:user":"1","xiaomi:user":"2"}`
	require.NoError(t, os.WriteFile(tokensName, []byte(data), 0600))
	SaveToken("garmin:user", "3")
	data = `{"garmin:user":"3","xiaomi:user":"2","zepp/xiaomi:user":"1"}`
	saved, err := os.ReadFile(tokensName)
	require.NoError(t, err)
	require.JSONEq(t, data, string(saved))

	require.NoError(t, os.WriteFile(tokensName, []byte(`{"xiaomi:user":"4"}`), 0600))
	require.Equal(t, "4", LoadToken("mifitness:user"))
}
