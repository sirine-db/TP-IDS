# TP-IDS - Authentication System

A secure authentication system implemented in both C and Python with password hashing, salt generation, and account lockout mechanisms.

## Features

- **User Registration & Authentication**
  - Username validation (exactly 5 lowercase letters)
  - Strong password requirements (8 characters: at least 1 lowercase, 1 uppercase, 1 digit)
  - SHA-256 password hashing with random salt
  
- **Security Features**
  - Account lockout after repeated failed login attempts
  - User passwords stored securely in `password.txt` as: `username:hash:salt`
  - Banned users list in `banned.txt`
  - Masked password input (displays `*` instead of characters)
  
- **Cross-Platform Support**
  - Works on Windows (using `conio.h` for masked input)
  - Works on Unix/Linux (using `termios.h` for masked input)

## Project Structure

```
├── app.c              # C implementation of the authentication system
├── app.py             # Python implementation
├── test.c             # C test suite
├── part2.c            # Part 2 of the C implementation
```

## Usage

### C Version

```bash
gcc -o app app.c
./app
```

Follow the prompts to:
1. Sign up (create new account)
2. Sign in (authenticate with existing credentials)
3. Exit

### Python Version

```bash
python app.py
```

## Technical Details

### Password Security
- Passwords are hashed using SHA-256
- Each password uses a unique 5-digit numeric salt
- Hash formula: `SHA256(password + salt)`
- Prevents rainbow table attacks through salting

### Account Lockout
- Tracks failed login attempts
- Locks account after configurable threshold
- Banned users are stored in `banned.txt`
- Prevents brute-force attacks

### Validation Rules
- **Username**: Exactly 5 lowercase letters [a-z]
- **Password**: 8 characters minimum
  - At least 1 lowercase letter
  - At least 1 uppercase letter  
  - At least 1 digit

## Files

| File | Purpose |
|------|---------|
| `app.c` | Main C implementation with full SHA-256 hashing |
| `app.py` | Python alternative implementation |
| `test.c` | Unit tests for C version |
| `part2.c` | Extended features/Part 2 implementation |
| `password.txt` | User database (created on first run) |
| `banned.txt` | Banned users list |
| `password.bak` | Backup of credentials |

## Author

Sirine-db

## License

Educational project