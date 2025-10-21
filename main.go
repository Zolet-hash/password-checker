package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"github.com/fatih/color"
	"golang.org/x/term"
)

// list of common weak passwords
var commonPasswords = []string{
	"123456", "password", "12345678", "qwerty", "abc123", "football",
	"letmein", "welcome", "admin", "monkey", "login", "iloveyou", "P@ssw0rd",
	"Pass@123", "Aa@123456", "Admin@123", "qwert123", "", "", "", "", "", "", "",
}

// checks if password is a known weak password
func checkDictionary(password string) bool {
	//password = strings.ToLower(password)
	for _, common := range commonPasswords {
		if password == common {
			return true
		}
	}
	return false
}

func evaluatePassword(password string) string {
	score := 0
	if len(password) >= 8 {
		score++
	}
	if matched, _ := regexp.MatchString(`[A-Z]`, password); matched {
		score++
	}
	if matched, _ := regexp.MatchString(`[a-z]`, password); matched {
		score++
	}
	if matched, _ := regexp.MatchString(`[0-9]`, password); matched {
		score++
	}
	if matched, _ := regexp.MatchString(`[!@#\$%\^&\*\(\)_\+\-=\[\]\{\};:'",.<>/?\\]`, password); matched {
		score++
	}

	//check dictionary weakness
	if checkDictionary(password) {
		return "WEAK ❌ (common password)"
	}

	//determine strength
	switch {
	case score <= 2:
		return "WEAK ❌"
	case score == 3 || score == 4:
		return "MEDIUM ⚠️"
	default:
		return "STRONG ✅"

	}

}

func main() {
	//CLI flag for password
	pwdFlag := flag.String("password", "", "password to check")
	flag.Parse()

	var password string

	if *pwdFlag == "" {
		fmt.Println("Enter password to check: ")
		reader := bufio.NewReader(os.Stdin)
		input, _ := reader.ReadString('\n')
		password = strings.TrimSpace(input)
	} else {
		password = *pwdFlag
	}

	if password == "" {
		fmt.Println("❌ No password provided.")
		os.Exit(1)
	}

	result := evaluatePassword(password)
	fmt.Println("Password Strength:", result)
}
