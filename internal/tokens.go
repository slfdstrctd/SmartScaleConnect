package internal

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"maps"
	"os"
	"strings"
)

const tokensName = "scaleconnect.json"

var tokens = map[string]string{}

func LoadToken(key string) string {
	readTokens()

	return tokens[replaceKey(key)]
}

func SaveToken(key string, value string) {
	readTokens()

	tokens[replaceKey(key)] = value

	data, err := json.Marshal(tokens)
	if err == nil {
		err = os.WriteFile(tokensName, append(data, '\n'), 0600)
	}
	if err != nil {
		log.Printf("save token error: %v\n", err)
	}
}

// readTokens reads the file every time, because another app instance can change it
func readTokens() {
	data, err := os.ReadFile(tokensName)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(data) == 0 {
		return
	}

	var saved map[string]string
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	if err != nil {
		log.Printf("read tokens error: %v\n", err)
	}

	maps.Copy(tokens, saved)
}

func replaceKey(key string) string {
	switch k, v, _ := strings.Cut(key, ":"); k {
	case AccMiFitness, AccXiaomiHome:
		return AccXiaomi + ":" + v
	}
	return key
}
