package modules

import (
	"reflect"
	"testing"
)

func TestCommonEmails(t *testing.T) {
	tests := []struct {
		name     string
		username string
		want     []string
	}{
		{
			name:     "one address per common provider",
			username: "hubwub2012",
			want: []string{
				"hubwub2012@gmail.com",
				"hubwub2012@yahoo.com",
				"hubwub2012@hotmail.com",
				"hubwub2012@outlook.com",
				"hubwub2012@icloud.com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CommonEmails(tt.username)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("CommonEmails(%q) = %v, want %v", tt.username, got, tt.want)
			}
		})
	}
}
