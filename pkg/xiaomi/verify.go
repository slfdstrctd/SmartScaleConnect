package xiaomi

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const accountURL = "https://account.xiaomi.com"

const needTerminal = "run the app once in a terminal without the -i and -r options"

// verify sends a code to the user's phone or email and finishes the login with it
func (c *Client) verify(notificationURL string) error {
	// important to check this before sending, because the number of codes per day is limited
	if c.Prompt == nil {
		return errors.New("xiaomi: verification code required, " + needTerminal)
	}

	// 1. get verification type
	var res1 struct {
		Flag int `json:"flag"`
	}
	listURL, err := resolveURL(strings.Replace(notificationURL, "/fe/service/identity/authStart", "/identity/list", 1))
	if err != nil {
		return err
	}
	res, _, err := c.accountRequest("GET", listURL, "", nil, &res1)
	if err != nil {
		return err
	}

	var name string
	switch res1.Flag {
	case 4:
		name = "Phone"
	case 8:
		name = "Email"
	default:
		return fmt.Errorf("xiaomi: unsupported verification type: %d", res1.Flag)
	}

	const authURL = accountURL + "/identity/auth/"
	flag := strconv.Itoa(res1.Flag)
	session := "identity_session=" + findCookie(res, "identity_session")

	// 2. get masked phone or email
	var res2 struct {
		MaskedPhone string `json:"maskedPhone"`
		MaskedEmail string `json:"maskedEmail"`
	}
	if _, _, err = c.accountRequest("GET", authURL+"verify"+name+"?_flag="+flag+"&_json=true", session, nil, &res2); err != nil {
		return err
	}

	// 3. send code, this may require a captcha
	var captcha, ick string
	for {
		form := url.Values{"_json": {"true"}, "icode": {captcha}, "retry": {"0"}}
		cookies := session
		if captcha != "" {
			cookies += "; ick=" + ick
		}

		var res3 struct {
			Code       int    `json:"code"`
			CaptchaURL string `json:"captchaUrl"`
		}
		_, body, err := c.accountRequest("POST", authURL+"send"+name+"Ticket", cookies, form, &res3)
		if err != nil {
			return err
		}
		if res3.CaptchaURL == "" && res3.Code == 0 {
			break
		}
		// other errors may come with a captcha too, so don't ask for it endlessly
		if res3.CaptchaURL == "" || res3.Code != codeWrongCaptcha && captcha != "" {
			return fmt.Errorf("xiaomi: %s", body)
		}
		if captcha, ick, err = c.askCaptcha(res3.CaptchaURL); err != nil {
			return err
		}
	}

	// 4. check code
	ticket, err := c.Prompt("Enter verification code sent to "+res2.MaskedPhone+res2.MaskedEmail, nil)
	if err != nil {
		return err
	}

	var res4 struct {
		Location string `json:"location"`
	}
	form := url.Values{"_flag": {flag}, "ticket": {ticket}, "trust": {"false"}, "_json": {"true"}}
	_, body, err := c.accountRequest("POST", authURL+"verify"+name, session, form, &res4)
	if err != nil {
		return err
	}
	if res4.Location == "" {
		return fmt.Errorf("xiaomi: %s", body)
	}

	location, err := resolveURL(res4.Location)
	if err != nil {
		return err
	}

	err = c.serviceLogin3(location)
	if err == errServiceToken {
		// verification may return only the pass token
		return c.LoginWithToken(c.Token())
	}
	return err
}

func (c *Client) askCaptcha(captchaURL string) (captcha, ick string, err error) {
	if c.Prompt == nil {
		return "", "", errors.New("xiaomi: captcha required, " + needTerminal)
	}

	captchaURL, err = resolveURL(captchaURL)
	if err != nil {
		return "", "", err
	}

	res, err := c.client.Get(captchaURL)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()

	image, err := io.ReadAll(res.Body)
	if err != nil {
		return "", "", err
	}

	captcha, err = c.Prompt("Enter captcha", image)
	return captcha, findCookie(res, "ick"), err
}

// resolveURL supports both absolute and relative links from Xiaomi responses
func resolveURL(link string) (string, error) {
	base, err := url.Parse(accountURL)
	if err != nil {
		return "", err
	}
	u, err := base.Parse(link)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

func findCookie(res *http.Response, name string) string {
	for _, cookie := range res.Cookies() {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}
