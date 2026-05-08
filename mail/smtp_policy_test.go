package mail

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLoginAuth_CredentialsMatrix(t *testing.T) {
	tests := []struct {
		name            string
		username        string
		password        string
		expectedStart   []byte
		expectedUser    []byte
		expectedPass    []byte
		expectedUnknown []byte
	}{
		{
			name:            "complete credentials",
			username:        "user",
			password:        "pass",
			expectedStart:   []byte("user"),
			expectedUser:    []byte("user"),
			expectedPass:    []byte("pass"),
			expectedUnknown: nil,
		},
		{
			name:            "both credentials empty",
			username:        "",
			password:        "",
			expectedStart:   []byte(""),
			expectedUser:    []byte(""),
			expectedPass:    []byte(""),
			expectedUnknown: nil,
		},
		{
			name:            "username only",
			username:        "user",
			password:        "",
			expectedStart:   []byte("user"),
			expectedUser:    []byte("user"),
			expectedPass:    []byte(""),
			expectedUnknown: nil,
		},
		{
			name:            "password only",
			username:        "",
			password:        "pass",
			expectedStart:   []byte(""),
			expectedUser:    []byte(""),
			expectedPass:    []byte("pass"),
			expectedUnknown: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := LoginAuth(tt.username, tt.password)

			method, payload, err := auth.Start(nil)
			assert.NoError(t, err)
			assert.Equal(t, "LOGIN", method)
			assert.Equal(t, tt.expectedStart, payload)

			nextUser, err := auth.Next([]byte("Username:"), true)
			assert.NoError(t, err)
			assert.Equal(t, tt.expectedUser, nextUser)

			nextPass, err := auth.Next([]byte("Password:"), true)
			assert.NoError(t, err)
			assert.Equal(t, tt.expectedPass, nextPass)

			nextUnknown, err := auth.Next([]byte("Unknown:"), true)
			assert.NoError(t, err)
			assert.Equal(t, tt.expectedUnknown, nextUnknown)

			nextNoMore, err := auth.Next([]byte("Username:"), false)
			assert.NoError(t, err)
			assert.Nil(t, nextNoMore)
		})
	}
}
