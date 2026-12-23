package xiaomi

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AlexxIT/SmartScaleConnect/pkg/core"
)

const (
	AppXiaomiHome = "xiaomiio"
	AppMiFitness  = "miothealth"
)

func (c *Client) Login(username, password string) error {
	var captcha, ick string

	for {
		res1, err := c.serviceLogin()
		if err != nil {
			return err
		}

		res2, err := c.serviceLogin2(res1, username, password, captcha, ick)
		if err != nil {
			return err
		}

		switch {
		case res2.CaptchaURL != "":
			// a wrong password may come with a captcha too, so don't ask for it endlessly
			if res2.Code != codeWrongCaptcha && captcha != "" || res2.Code == codeRejected && c.Prompt == nil {
				return res2.err()
			}
			if captcha, ick, err = c.askCaptcha(res2.CaptchaURL); err != nil {
				return err
			}
		case res2.NotificationURL != "":
			return c.verify(res2.NotificationURL)
		default:
			return c.serviceLogin3(res2.Location)
		}
	}
}

type loginResponse1 struct {
	//ServiceParam   string      `json:"serviceParam"`
	Qs string `json:"qs"`
	//Code           int         `json:"code"`
	//Description    string      `json:"description"`
	//SecurityStatus int         `json:"securityStatus"`
	Sign string `json:"_sign"`
	Sid  string `json:"sid"`
	//Result         string      `json:"result"`
	//CaptchaUrl     interface{} `json:"captchaUrl"`
	Callback string `json:"callback"`
	//Location       string      `json:"location"`
	//Pwd            int         `json:"pwd"`
	//Child          int         `json:"child"`
	//Desc           string      `json:"desc"`
}

func (c *Client) serviceLogin() (*loginResponse1, error) {
	var res1 loginResponse1
	_, _, err := c.accountRequest("GET", accountURL+"/pass/serviceLogin?_json=true&sid="+c.sid, "", nil, &res1)
	return &res1, err
}

const (
	codeRejected     = 70016 // wrong username, password or token
	codeWrongCaptcha = 87001
)

type loginResponse2 struct {
	body []byte
	//Qs             string      `json:"qs"`
	Ssecurity []byte `json:"ssecurity"`
	Code      int    `json:"code"`
	PassToken string `json:"passToken"`
	//Description    string      `json:"description"`
	//SecurityStatus int         `json:"securityStatus"`
	//Nonce          int64       `json:"nonce"`
	UserId int64 `json:"userId"`
	//CUserId        string      `json:"cUserId"`
	//Result         string      `json:"result"`
	//Psecurity      string      `json:"psecurity"`
	CaptchaURL      string `json:"captchaUrl"`
	NotificationURL string `json:"notificationUrl"`
	Location        string `json:"location"`
	//Pwd            int         `json:"pwd"`
	//Child          int         `json:"child"`
	//Desc           string      `json:"desc"`
}

func (c *Client) loginRequest(method, url, cookies string, form url.Values) (*loginResponse2, error) {
	var res2 loginResponse2
	_, body, err := c.accountRequest(method, url, cookies, form, &res2)
	if err != nil {
		return nil, err
	}
	res2.body = body

	// a rejected login may have a location of the login page
	if res2.CaptchaURL == "" && res2.NotificationURL == "" && (res2.Code != 0 || res2.Location == "") {
		return nil, res2.err()
	}

	return &res2, nil
}

func (r *loginResponse2) err() error {
	return fmt.Errorf("xiaomi: %s", r.body)
}

func (c *Client) serviceLogin2(res1 *loginResponse1, username, password, captcha, ick string) (*loginResponse2, error) {
	hash := fmt.Sprintf("%X", md5.Sum([]byte(password)))

	form := url.Values{
		"_json":    {"true"},
		"hash":     {hash},
		"sid":      {res1.Sid},
		"callback": {res1.Callback},
		"_sign":    {res1.Sign},
		"qs":       {res1.Qs},
		"user":     {username},
	}
	cookies := "deviceId=" + core.RandString(16, 62)

	if captcha != "" {
		form.Set("captCode", captcha)
		cookies += "; ick=" + ick
	}

	res2, err := c.loginRequest("POST", accountURL+"/pass/serviceLoginAuth2", cookies, form)
	if err != nil {
		return nil, err
	}

	c.passToken = res2.PassToken
	c.ssecurity = res2.Ssecurity
	c.userID = res2.UserId

	return res2, nil
}

var errServiceToken = errors.New("xiaomi: missing serviceToken")

func (c *Client) serviceLogin3(location string) error {
	var cUserID, serviceToken string

	for range 2 {
		res, err := c.client.Get(location)
		if err != nil {
			// don't show the link in the logs, because it has a login ticket
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				err = fmt.Errorf("xiaomi: %w", urlErr.Err)
			}
			return err
		}
		res.Body.Close()

		final := res.Request.URL

		// after verification the auth data is spread over all redirects
		var chain []*http.Response
		for ; res != nil; res = res.Request.Response {
			chain = append(chain, res)
		}

		for _, res = range slices.Backward(chain) { // from the first to the last
			for _, cookie := range res.Cookies() {
				if cookie.Value == "" || cookie.MaxAge < 0 || !cookie.Expires.IsZero() && cookie.Expires.Before(time.Now()) {
					continue // removed cookie
				}

				switch cookie.Name {
				case "userId":
					if userID, err := strconv.ParseInt(cookie.Value, 10, 64); err == nil {
						c.userID = userID
					}
				case "cUserId":
					cUserID = cookie.Value
				case "serviceToken":
					serviceToken = cookie.Value
				case "passToken":
					c.passToken = cookie.Value
				}
			}

			if s := res.Header.Get("Extension-Pragma"); s != "" {
				var res1 struct {
					Ssecurity []byte `json:"ssecurity"`
				}
				if err = json.Unmarshal([]byte(s), &res1); err != nil {
					return err
				}
				if len(res1.Ssecurity) > 0 {
					c.ssecurity = res1.Ssecurity
				}
			}
		}

		// redirects may stop on a confirmation page, which can be skipped
		skipURL := final.Query().Get("skipUrl")
		if serviceToken != "" || skipURL == "" {
			break
		}

		u, err := final.Parse(skipURL)
		if err != nil {
			return err
		}
		location = u.String()
	}

	if serviceToken == "" {
		return errServiceToken
	}

	if c.userID == 0 || c.passToken == "" || len(c.ssecurity) == 0 {
		return errors.New("xiaomi: incomplete login response")
	}

	c.cookies = fmt.Sprintf("userId=%d; cUserId=%s; serviceToken=%s", c.userID, cUserID, serviceToken)

	return nil
}

func (c *Client) OAuth2(params, username, password string) (string, error) {
	res1, err := c.oauth2Authorize(params)
	if err != nil {
		return "", err
	}

	res2, err := c.serviceLogin2(res1, username, password, "", "")
	if err != nil {
		return "", err
	}
	if res2.CaptchaURL != "" || res2.NotificationURL != "" {
		return "", errors.New("xiaomi: captcha or verification code required, not supported for this login")
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Timeout: time.Minute,
		Jar:     jar, // important to support cookies
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	res, err := client.Get(res2.Location)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	location := res.Header.Get("Location")
	_, code, _ := strings.Cut(location, "=")

	return code, nil
}

func (c *Client) oauth2Authorize(params string) (*loginResponse1, error) {
	var json1 struct {
		Data struct {
			OauthLoginUrl string `json:"oauthLoginUrl"`
		} `json:"data"`
	}
	if _, _, err := c.accountRequest("GET", accountURL+"/oauth2/authorize?"+params, "", nil, &json1); err != nil {
		return nil, err
	}

	var res1 loginResponse1
	_, _, err := c.accountRequest("GET", json1.Data.OauthLoginUrl, "", nil, &res1)
	return &res1, err
}

func (c *Client) Request(baseURL, apiURL, params string, headers map[string]string) ([]byte, error) {
	form := url.Values{"data": {params}}

	nonce := GenNonce()
	signedNonce := GenSignedNonce(c.ssecurity, nonce)

	// 1. gen hash for data param
	form.Set("rc4_hash__", GenSignature64("POST", apiURL, form, signedNonce))

	// 2. encrypt data and hash params
	for _, v := range form {
		ciphertext, err := Crypt(signedNonce, []byte(v[0]))
		if err != nil {
			return nil, err
		}
		v[0] = base64.StdEncoding.EncodeToString(ciphertext)
	}

	// 3. add signature for encrypted data and hash params
	form.Set("signature", GenSignature64("POST", apiURL, form, signedNonce))

	// 4. add nonce
	form.Set("_nonce", base64.StdEncoding.EncodeToString(nonce))

	req, err := http.NewRequest("POST", baseURL+apiURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Cookie", c.cookies)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return nil, errors.New(res.Status)
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}

	ciphertext, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil {
		return nil, err
	}

	plaintext, err := Crypt(signedNonce, ciphertext)
	if err != nil {
		return nil, err
	}

	var res1 struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Result  json.RawMessage `json:"result"`
	}
	if err = json.Unmarshal(plaintext, &res1); err != nil {
		return nil, err
	}

	if res1.Code != 0 {
		return nil, errors.New("xiaomi: " + res1.Message)
	}

	return res1.Result, nil
}

func (c *Client) LoginWithToken(token string) error {
	userID, passToken, _ := strings.Cut(token, ":")

	cookies := fmt.Sprintf("userId=%s; passToken=%s", userID, passToken)
	res2, err := c.loginRequest("GET", accountURL+"/pass/serviceLogin?_json=true&sid="+c.sid, cookies, nil)
	if err != nil {
		return err
	}
	if res2.Code != 0 || res2.Location == "" {
		return res2.err()
	}

	c.passToken = passToken
	if res2.PassToken != "" {
		c.passToken = res2.PassToken
	}
	c.ssecurity = res2.Ssecurity
	c.userID = res2.UserId

	return c.serviceLogin3(res2.Location)
}

func (c *Client) Token() string {
	return fmt.Sprintf("%d:%s", c.userID, c.passToken)
}

const loginPrefix = "&&&START&&&"

// accountRequest sends a login request and parses the JSON response to v
func (c *Client) accountRequest(method, url, cookies string, form url.Values, v any) (*http.Response, []byte, error) {
	req, err := http.NewRequest(method, url, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, err
	}

	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}

	res, err := c.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, nil, err
	}

	body, ok := bytes.CutPrefix(body, []byte(loginPrefix))
	if !ok {
		return nil, nil, errors.New("xiaomi: wrong loginPrefix")
	}

	return res, body, json.Unmarshal(body, v)
}

func GenNonce() []byte {
	ts := time.Now().Unix() / 60

	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce[:8])
	binary.BigEndian.PutUint32(nonce[8:], uint32(ts))
	return nonce
}

func GenSignedNonce(ssecurity, nonce []byte) []byte {
	hasher := sha256.New()
	hasher.Write(ssecurity)
	hasher.Write(nonce)
	return hasher.Sum(nil)
}

func Crypt(key, plaintext []byte) ([]byte, error) {
	cipher, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}

	tmp := make([]byte, 1024)
	cipher.XORKeyStream(tmp, tmp)

	ciphertext := make([]byte, len(plaintext))
	cipher.XORKeyStream(ciphertext, plaintext)

	return ciphertext, nil
}

func GenSignature64(method, path string, values url.Values, signedNonce []byte) string {
	s := method + "&" + path + "&data=" + values.Get("data")
	if values.Has("rc4_hash__") {
		s += "&rc4_hash__=" + values.Get("rc4_hash__")
	}
	s += "&" + base64.StdEncoding.EncodeToString(signedNonce)

	hasher := sha1.New()
	hasher.Write([]byte(s))
	signature := hasher.Sum(nil)

	return base64.StdEncoding.EncodeToString(signature)
}
