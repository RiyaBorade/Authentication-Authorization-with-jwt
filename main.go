package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
)

// This secret key is used to sign the JWTs.
// In a real application, load this from an environment variable!
var jwtSecret = []byte("my_super_secret_key")

// User struct defines the user model.
type User struct {
	ID       int
	Username string
	Password string // In production, this should be a hashed password.
	Role     string
}

// A simple in-memory user store (replace with a database in a real app).
var users = map[string]User{
	"alice": {ID: 1, Username: "alice", Password: "password123", Role: "user"},
	"bob":   {ID: 2, Username: "bob", Password: "password123", Role: "admin"},
}

// main is the entry point of the application.
func main() {
	r := chi.NewRouter()

	// Public route for user login.
	r.Post("/login", loginHandler)

	// Group of routes that require authentication.
	r.Group(func(r chi.Router) {
		// Apply the JWT authentication middleware to this group.
		r.Use(AuthMiddleware)

		// Route accessible to any authenticated user.
		r.Get("/profile", profileHandler)

		// Sub-group for routes that require "admin" role.
		r.Group(func(r chi.Router) {
			// Apply the role-based access control middleware.
			r.Use(RoleMiddleware("admin"))
			r.Get("/admin", adminHandler)
		})
	})

	fmt.Println("Starting server on :8080")
	if err := http.ListenAndServe(":8080", r); err != nil {
		log.Fatalf("could not start server: %s", err.Error())
	}
}

// loginHandler authenticates the user and returns a JWT.
func loginHandler(w http.ResponseWriter, r *http.Request) {
	var creds struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	user, ok := users[creds.Username]
	if !ok || user.Password != creds.Password {
		http.Error(w, "Invalid username or password", http.StatusUnauthorized)
		return
	}

	token, err := generateJWT(user.ID, user.Role)
	if err != nil {
		http.Error(w, "Could not generate token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"token": token})
}

// profileHandler is a protected route for any logged-in user.
func profileHandler(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(jwt.MapClaims)
	userID := claims["user_id"]
	w.Write([]byte(fmt.Sprintf("Welcome User ID: %.0f", userID)))
}

// adminHandler is a protected route for users with the "admin" role.
func adminHandler(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(jwt.MapClaims)
	role := claims["role"]
	w.Write([]byte(fmt.Sprintf("Welcome to the Admin Panel! Your role is: %s", role)))
}

// generateJWT creates and signs a new JWT for a given user.
func generateJWT(userID int, role string) (string, error) {
	claims := jwt.MapClaims{
		"user_id": userID,
		"role":    role,
		"exp":     time.Now().Add(time.Hour * 24).Unix(), // Token expires in 24 hours
		"iat":     time.Now().Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret)
}

// AuthMiddleware decodes and validates the JWT from the Authorization header.
func AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "Authorization header required", http.StatusUnauthorized)
			return
		}

		tokenString := strings.TrimPrefix(authHeader, "Bearer ")
		if tokenString == authHeader {
			http.Error(w, "Invalid token format", http.StatusUnauthorized)
			return
		}

		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return jwtSecret, nil
		})

		if err != nil || !token.Valid {
			http.Error(w, "Invalid token", http.StatusUnauthorized)
			return
		}

		if claims, ok := token.Claims.(jwt.MapClaims); ok {
			ctx := context.WithValue(r.Context(), "claims", claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		} else {
			http.Error(w, "Invalid token claims", http.StatusUnauthorized)
		}
	})
}

// RoleMiddleware checks if the user's role is allowed to access an endpoint.
func RoleMiddleware(allowedRoles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := r.Context().Value("claims").(jwt.MapClaims)
			if !ok {
				http.Error(w, "Could not retrieve claims", http.StatusInternalServerError)
				return
			}

			role, ok := claims["role"].(string)
			if !ok {
				http.Error(w, "Role not found in token", http.StatusForbidden)
				return
			}

			isAllowed := false
			for _, allowedRole := range allowedRoles {
				if role == allowedRole {
					isAllowed = true
					break
				}
			}

			if !isAllowed {
				http.Error(w, "Access denied. Insufficient permissions.", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
