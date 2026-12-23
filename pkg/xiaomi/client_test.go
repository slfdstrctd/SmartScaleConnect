package xiaomi

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AlexxIT/SmartScaleConnect/pkg/core"
	"github.com/stretchr/testify/require"
)

type transport http.HandlerFunc

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	f(w, req)
	res := w.Result()
	res.Request = req
	return res, nil
}

const ssecurity = "c2VjcmV0" // secret

func newVerifyClient(confirmURL string, sent *int) *Client {
	c := NewClient(AppMiFitness)
	c.client.Transport = transport(func(w http.ResponseWriter, r *http.Request) {
		setCookie := func(name, value string) {
			http.SetCookie(w, &http.Cookie{Name: name, Value: value})
		}

		setAuth := func() {
			setCookie("userId", "42")
			setCookie("passToken", "V1:token")
			w.Header().Set("Extension-Pragma", fmt.Sprintf(`{"ssecurity":%q}`, ssecurity))
		}

		switch r.Method + r.URL.Path {
		case "GET/pass/serviceLogin":
			if cookie, _ := r.Cookie("passToken"); cookie != nil {
				_, _ = fmt.Fprintf(w, `&&&START&&&{"ssecurity":%q,"userId":42,"location":"https://sts/"}`, ssecurity)
			} else {
				_, _ = w.Write([]byte(`&&&START&&&{"code":70016}`))
			}
		case "POST/pass/serviceLoginAuth2":
			_, _ = w.Write([]byte(`&&&START&&&{"captchaUrl":null,"notificationUrl":"https://xiaomi/fe/service/identity/authStart"}`))
		case "GET/identity/list":
			setCookie("identity_session", "session")
			_, _ = w.Write([]byte(`&&&START&&&{"flag":8}`))
		case "GET/identity/auth/verifyEmail":
			_, _ = w.Write([]byte(`&&&START&&&{"maskedEmail":"a***@mail.com"}`))
		case "POST/identity/auth/sendEmailTicket":
			*sent++
			_, _ = w.Write([]byte(`&&&START&&&{"code":0}`))
		case "POST/identity/auth/verifyEmail":
			if r.FormValue("ticket") == "123456" && r.Header.Get("Cookie") == "identity_session=session" {
				_, _ = w.Write([]byte(`&&&START&&&{"location":"/verified"}`))
			} else {
				_, _ = w.Write([]byte(`&&&START&&&{"code":10001}`))
			}
		case "GET/verified":
			if !strings.Contains(confirmURL, "skipUrl") {
				setAuth()
			}
			http.Redirect(w, r, confirmURL, http.StatusFound)
		case "GET/skip":
			setAuth()
			http.Redirect(w, r, "https://sts/", http.StatusFound)
		case "GET/":
			setCookie("cUserId", "c42")
			setCookie("serviceToken", "service")
		}
	})
	return c
}

func TestLoginVerify(t *testing.T) {
	for name, confirmURL := range map[string]string{
		"direct":          "https://sts/",
		"skip page":       "https://xiaomi/fe/confirm?skipUrl=%2Fskip",
		"only pass token": "https://xiaomi/fe/confirm",
	} {
		t.Run(name, func(t *testing.T) {
			var sent int
			c := newVerifyClient(confirmURL, &sent)
			c.Prompt = func(text string, image []byte) (string, error) {
				require.Contains(t, text, "a***@mail.com")
				return "123456", nil
			}
			require.NoError(t, c.Login("user", "pass"))
			require.Equal(t, 1, sent)
			require.Equal(t, "42:V1:token", c.Token())
			require.Equal(t, "userId=42; cUserId=c42; serviceToken=service", c.cookies)
		})
	}
}

func TestLoginVerifyWithoutPrompt(t *testing.T) {
	var sent int
	c := newVerifyClient("https://sts/", &sent)
	require.ErrorContains(t, c.Login("user", "pass"), "verification code required")
	require.Zero(t, sent) // the number of codes per day is limited
}

// newDataClient decrypts requests and encrypts results
func newDataClient(handler func(r *http.Request, data []byte) string) *Client {
	c := NewClient(AppMiFitness)
	c.ssecurity = []byte("secret")
	c.client.Transport = transport(func(w http.ResponseWriter, r *http.Request) {
		nonce, _ := base64.StdEncoding.DecodeString(r.FormValue("_nonce"))
		key := GenSignedNonce(c.ssecurity, nonce)
		data, _ := base64.StdEncoding.DecodeString(r.FormValue("data"))
		data, _ = Crypt(key, data)
		data, _ = Crypt(key, []byte(`{"code":0,"result":`+handler(r, data)+`}`))
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(data)))
	})
	return c
}

func TestAddWeights(t *testing.T) {
	local := time.Local
	defer func() { time.Local = local }()
	time.Local, _ = time.LoadLocation("Europe/Berlin")

	var urls []string
	var items []map[string]any
	result := true

	c := newDataClient(func(r *http.Request, data []byte) string {
		var params struct {
			DataList []map[string]any `json:"data_list"`
		}
		require.NoError(t, json.Unmarshal(data, &params))
		urls = append(urls, r.URL.String())
		items = append(items, params.DataList...)
		return fmt.Sprintf(`{"result":%t}`, result)
	})
	require.ErrorContains(t, c.AddWeights([]*core.Weight{{Date: time.Now()}}), "unsupported region")
	c.region = "de"

	weights := make([]*core.Weight, 130)
	for i := range weights {
		weights[i] = &core.Weight{Date: time.Date(2025, 7, 1, 0, i, 0, 0, time.UTC), Weight: 69.8, BasalMetabolism: 1582}
	}
	weights[1].Source = "blt.3.scale"

	require.NoError(t, c.AddWeights(weights))
	require.Equal(t, strings.Repeat("https://de.hlth.io.mi.com/app/v1/data/up_fitness_data ", 3), strings.Join(urls, " ")+" ")
	require.Len(t, items, 130)
	require.Equal(t, map[string]any{
		"sid": manualSource, "key": "weight", "time": 1751328000.0, "zone_offset": 7200.0, // summer time
		"value": `{"basal_metabolism":1582,"time":1751328000,"weight":69.8}`,
	}, items[0])
	require.Equal(t, "blt.3.scale", items[1]["sid"])

	result = false
	require.ErrorContains(t, c.AddWeights(weights), "rejected")

	c.region = "eu"
	require.ErrorContains(t, c.AddWeights(weights), "unsupported region")
}

func TestReplaceWeight(t *testing.T) {
	var sent map[string][]map[string]any
	c := newDataClient(func(r *http.Request, data []byte) string {
		if strings.HasSuffix(r.URL.Path, "/get_fitness_data_by_time") {
			// time of the record and of the value are different
			return `{"data_list":[{"sid":"blt","key":"weight","time":1751328005,"zone_offset":-3600,"zone_name":"Atlantic/Azores","value":"{\"time\":1751328000,\"weight\":70,\"body_fat_rate\":21,\"body_score\":80,\"trunk_fat_mass\":4.2}"}]}`
		}
		sent = nil
		_ = json.Unmarshal(data, &sent) // skip error for phone_id
		return `{"result":true}`
	})

	weights, err := c.GetFilterWeights("de")
	require.NoError(t, err)
	require.Len(t, weights, 1)

	// source has only two params
	src := &core.Weight{Date: weights[0].Date, Weight: 70, BodyFat: 20, Source: "other"}
	require.False(t, c.Equal(src, weights[0]))
	require.NoError(t, c.AddWeights([]*core.Weight{src}))
	require.Equal(t, []map[string]any{{
		"sid": "blt", "key": "weight", "time": 1751328005.0, "zone_offset": -3600.0, "zone_name": "Atlantic/Azores",
		"value": `{"body_fat_rate":20,"body_score":80,"time":1751328000,"trunk_fat_mass":4.2,"weight":70}`,
	}}, sent["data_list"])

	require.NoError(t, c.DeleteWeight(weights[0]))
	require.Equal(t, []map[string]any{{"sid": "blt", "key": "weight", "time": 1751328005.0}}, sent["keys"])
}

func TestAddWeightsWrongDate(t *testing.T) {
	var uploads int
	c := newDataClient(func(r *http.Request, data []byte) string {
		uploads++
		require.NotContains(t, string(data), "-62135596800")
		return `{"result":true}`
	})
	c.region = "cn"
	err := c.AddWeights([]*core.Weight{
		{Weight: 70}, {Weight: 71, Date: time.Unix(1751328000, 0)}, {Weight: 72, Date: time.Now().AddDate(1, 0, 0)},
	})
	require.ErrorContains(t, err, "skipped 2 weights")
	require.Equal(t, 1, uploads) // right weights are uploaded
}

func TestEqual(t *testing.T) {
	c := NewClient(AppMiFitness)
	dst := &core.Weight{Weight: 69.8, BMI: 23.6, BodyScore: 82}
	require.True(t, c.Equal(&core.Weight{Weight: 69.8, BMI: 23.55}, dst)) // unknown score
	require.False(t, c.Equal(&core.Weight{Weight: 69.8, BMI: 23.4}, dst))
	require.False(t, c.Equal(&core.Weight{Weight: 69.9}, &core.Weight{Weight: 70}))
	require.False(t, c.Equal(&core.Weight{Weight: 69.8, HeartRate: 60}, dst))
}

// newLoginClient returns the same auth response for any password
func newLoginClient(auth string) *Client {
	c := NewClient(AppMiFitness)
	c.client.Transport = transport(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Host + r.URL.Path {
		case "account.xiaomi.com/pass/serviceLogin", "account.xiaomi.com/identity/list":
			_, _ = w.Write([]byte(`&&&START&&&{"flag":1}`))
		case "account.xiaomi.com/pass/serviceLoginAuth2":
			_, _ = w.Write([]byte("&&&START&&&" + auth))
		case "account.xiaomi.com/pass/getCode":
			_, _ = w.Write([]byte("image"))
		default:
			http.Error(w, r.URL.String(), http.StatusNotFound)
		}
	})
	return c
}

func TestLoginRejected(t *testing.T) {
	for name, auth := range map[string]string{
		"login page":       `{"code":70016,"desc":"wrong","location":"https://account.xiaomi.com/fe/service/login"}`,
		"relative captcha": `{"code":70016,"desc":"wrong","captchaUrl":"/pass/getCode?icodeType=login"}`,
		"absolute captcha": `{"code":70016,"desc":"wrong","captchaUrl":"https://account.xiaomi.com/pass/getCode"}`,
	} {
		t.Run(name, func(t *testing.T) {
			c := newLoginClient(auth)
			require.ErrorContains(t, c.Login("user", "pass"), `"desc":"wrong"`)

			var asked int
			c.Prompt = func(text string, image []byte) (string, error) {
				asked++
				require.Equal(t, 1, asked) // no endless questions
				require.Equal(t, "image", string(image))
				return "captcha", nil
			}
			require.ErrorContains(t, c.Login("user", "pass"), `"desc":"wrong"`)
		})
	}
}

func TestLoginRelativeNotification(t *testing.T) {
	c := newLoginClient(`{"code":0,"notificationUrl":"/fe/service/identity/authStart?context=1"}`)
	c.Prompt = func(text string, image []byte) (string, error) { return "", nil }
	require.ErrorContains(t, c.Login("user", "pass"), "unsupported verification type: 1")
}

func TestVerifyCaptcha(t *testing.T) {
	c := NewClient(AppMiFitness)
	c.client.Transport = transport(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("icode") == "right" {
			_, _ = w.Write([]byte(`&&&START&&&{"flag":4,"code":1,"desc":"limit","captchaUrl":"/code"}`))
		} else {
			_, _ = w.Write([]byte(`&&&START&&&{"flag":4,"code":87001,"captchaUrl":"/code"}`))
		}
	})
	answers := []string{"wrong", "right"}
	c.Prompt = func(text string, image []byte) (string, error) {
		require.NotEmpty(t, answers) // no endless questions
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	}
	require.ErrorContains(t, c.verify("/fe/service/identity/authStart"), "limit")
	require.Empty(t, answers)
}

func TestLoginRemovedCookies(t *testing.T) {
	c := NewClient(AppMiFitness)
	c.client.Transport = transport(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/1":
			w.Header().Add("Set-Cookie", "passToken=old")
			w.Header().Add("Set-Cookie", "userId=42")
			w.Header().Set("Extension-Pragma", fmt.Sprintf(`{"ssecurity":%q}`, ssecurity))
			http.Redirect(w, r, "/2", http.StatusFound)
		case "/2":
			w.Header().Add("Set-Cookie", "passToken=new")
			w.Header().Add("Set-Cookie", "userId=; Max-Age=0")
			w.Header().Set("Extension-Pragma", `{"nonce":1}`)
			http.Redirect(w, r, "/3", http.StatusFound)
		case "/3":
			w.Header().Add("Set-Cookie", "passToken=EXPIRED; Expires=Thu, 01-Jan-1970 00:00:10 GMT")
			w.Header().Add("Set-Cookie", "serviceToken=service")
		}
	})
	require.NoError(t, c.serviceLogin3("https://sts/1"))
	require.Equal(t, "42:new", c.Token())
	require.Equal(t, "secret", string(c.ssecurity))
}
