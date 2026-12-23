package internal

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/AlexxIT/SmartScaleConnect/pkg/core"
	"github.com/AlexxIT/SmartScaleConnect/pkg/xiaomi"
	"github.com/stretchr/testify/require"
)

type fakeAccount struct {
	core.Account
	core.AccountWithAddWeights
	filter string
	added  []*core.Weight
}

func (a *fakeAccount) GetFilterWeights(name string) ([]*core.Weight, error) {
	a.filter = name
	cacheTS = time.Time{} // accounts cache expires during the request
	return nil, nil
}

func (a *fakeAccount) AddWeights(weights []*core.Weight) error {
	a.added = weights
	return nil
}

type transport func(r *http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeXiaomi has one weight, returns paths of all requests
func fakeXiaomi(t *testing.T, stsError error) *[]string {
	t.Chdir(t.TempDir())
	original := http.DefaultTransport
	t.Cleanup(func() {
		http.DefaultTransport = original
		accounts, cacheTS, prompt = nil, time.Time{}, nil
		tokens, loginErrors = map[string]string{}, map[string]error{}
	})
	SaveToken("mifitness:user", "42:token")

	var paths []string
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, path.Base(r.URL.Path))
		w := httptest.NewRecorder()

		const start = "&&&START&&&"
		switch r.URL.Path {
		case "/pass/serviceLogin":
			_, _ = w.WriteString(start + `{"ssecurity":"c2VjcmV0","userId":42,"location":"https://sts/sts?auth=ticket"}`)
		case "/pass/serviceLoginAuth2":
			_, _ = w.WriteString(start + `{"code":0,"notificationUrl":"/fe/service/identity/authStart"}`)
		case "/sts":
			if stsError != nil {
				return nil, stsError
			}
			w.Header().Set("Set-Cookie", "serviceToken=service")
		case "/app/v1/data/get_fitness_data_by_time", "/app/v1/data/up_fitness_data":
			result := `{"result":true,"data_list":[{"sid":"blt","key":"weight","time":1751328000,"value":"{\"time\":1751328000,\"weight\":70}"}]}`
			nonce, _ := base64.StdEncoding.DecodeString(r.FormValue("_nonce"))
			data, _ := xiaomi.Crypt(xiaomi.GenSignedNonce([]byte("secret"), nonce), []byte(`{"code":0,"result":`+result+`}`))
			_, _ = w.WriteString(base64.StdEncoding.EncodeToString(data))
		default:
			_, _ = w.WriteString(start + `{"flag":8,"code":0}`)
		}

		res := w.Result()
		res.Request = r
		return res, nil
	})
	return &paths
}

func TestReplaceMiFitness(t *testing.T) {
	paths := fakeXiaomi(t, nil)
	src := []*core.Weight{{Date: time.Unix(1751328000, 0), Weight: 71}}
	require.NoError(t, SetWeights("mifitness user pass de", src))
	// weight shouldn't be deleted before the upload, because the upload may fail
	require.Equal(t, "serviceLogin sts get_fitness_data_by_time up_fitness_data", strings.Join(*paths, " "))
}

func TestLoginErrors(t *testing.T) {
	paths := fakeXiaomi(t, errors.New("sts is down"))

	_, err := GetWeights("mifitness user pass")
	require.ErrorContains(t, err, "verification code required")
	require.ErrorContains(t, err, "sts is down")
	require.NotContains(t, err.Error(), "ticket")

	// a new code shouldn't be sent for every sync
	prompt = func(text string, image []byte) (string, error) { return "wrong", nil }
	for _, from := range []string{"mifitness user pass", "xiaomihome user pass de model", "mifitness user pass"} {
		_, err = GetWeights(from)
		require.ErrorContains(t, err, `{"flag":8,"code":0}`)
	}
	require.Equal(t, 1, strings.Count(strings.Join(*paths, " "), "sendEmailTicket"))
}

func TestAppendAccountSameClient(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Cleanup(func() { accounts, cacheTS = nil, time.Time{} })

	acc := &fakeAccount{}
	accounts = map[string]core.Account{"mifitness:user": acc}
	cacheTS = time.Now().Add(time.Hour)

	// new login with the empty user is impossible, so the second GetAccount fails the test
	src := []*core.Weight{{Date: time.Unix(1751328000, 0), Weight: 70}}
	require.NoError(t, SetWeights("mifitness user pass de", src))
	require.Equal(t, "de", acc.filter)
	require.Equal(t, src, acc.added)
}
