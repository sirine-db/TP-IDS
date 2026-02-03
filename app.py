import time
import random
import hashlib
import os
import sys
import getpass

PASSWORD_FILE = "password.txt"
BANNED_FILE = "banned.txt"


# -----------------------
#  UTILITY FUNCTIONS
# -----------------------

def generate_salt():
    """Generate 5-digit numeric salt."""
    return str(random.randint(10000, 99999))


def hash_password(password, salt):
    """Hash password using SHA-256 + salt."""
    return hashlib.sha256((password + salt).encode()).hexdigest()


def save_user(username, hashed_password, salt):
    """Save user credentials to password.txt."""
    with open(PASSWORD_FILE, "a") as f:
        f.write(f"{username}:{hashed_password}:{salt}\n")


def load_users():
    """Load all users from password.txt."""
    if not os.path.exists(PASSWORD_FILE):
        return {}

    users = {}
    with open(PASSWORD_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    username, hashed_pw, salt = line.split(":")
                    users[username] = (hashed_pw, salt)
                except ValueError:
                    # skip malformed lines
                    continue
    return users


def load_banned():
    """Return a set of banned usernames from BANNED_FILE."""
    if not os.path.exists(BANNED_FILE):
        return set()
    banned = set()
    with open(BANNED_FILE, "r") as f:
        for line in f:
            raw = line.strip()
            if not raw:
                continue
            # support lines formatted as either 'username' or 'username:hash:salt'
            name = raw.split(":")[0]
            if name:
                banned.add(name)
    return banned


def append_banned(username, hashed_pw=None, salt=None):
    """Append a username to the banned file.
    If `hashed_pw` and `salt` are provided, write the full credential line
    in the same format as `password.txt` (username:hashed_pw:salt). Otherwise
    write just the username on its own line (backwards-compatible).
    """
    with open(BANNED_FILE, "a") as f:
        if hashed_pw is not None and salt is not None:
            f.write(f"{username}:{hashed_pw}:{salt}\n")
        else:
            f.write(f"{username}\n")


def remove_user_from_password_file(username):
    """Remove a user's entry from the password file (if present)."""
    if not os.path.exists(PASSWORD_FILE):
        return
    kept_lines = []
    with open(PASSWORD_FILE, "r") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                parts = line.strip().split(":")
                u = parts[0]
            except Exception:
                # malformed line -> keep it as-is
                kept_lines.append(line)
                continue
            if u != username:
                kept_lines.append(line)

    # Overwrite file with remaining users
    with open(PASSWORD_FILE, "w") as f:
        f.writelines(kept_lines)


def is_valid_username(username):
    return len(username) == 5 and username.isalpha() and username.islower()


def is_valid_password_format(password):
    """Check signup/signin password format requirement:
       - exactly 8 characters
       - at least one lowercase, one uppercase, and one digit
    """
    if len(password) != 8:
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.isdigit() for c in password):
        return False
    return True


def input_password_mask(prompt="Password: "):
    """Read a password from stdin while displaying '*' for each char on Windows.
    On non-Windows platforms this falls back to getpass.getpass() (input hidden).
    Returns the entered string (does not include trailing newline).
    """
    # Windows implementation with msvcrt to show '*' per char
    if os.name == "nt":
        try:
            import msvcrt
        except Exception:
            # fallback
            return getpass.getpass(prompt)

        sys.stdout.write(prompt)
        sys.stdout.flush()
        chars = []
        while True:
            ch = msvcrt.getwch()
            # Enter/Return
            if ch == "\r" or ch == "\n":
                sys.stdout.write("\n")
                return "".join(chars)
            # Ctrl-C -> treat as cancel/back to avoid unhandled exception
            if ch == "\x03":
                sys.stdout.write("\n")
                sys.stdout.flush()
                return "back"
            # Backspace
            if ch == "\x08":
                if chars:  
                    chars.pop()
                    # move cursor back, write space, move back again
                    sys.stdout.write('\b \b')
                    sys.stdout.flush()
                continue
            # Ignore special prefixes
            if ch in ('\x00', '\xe0'):
                # consume next char and ignore
                _ = msvcrt.getwch()
                continue
            # Normal character
            chars.append(ch)
            sys.stdout.write("*")
            sys.stdout.flush()
    else:
        # On other OSes, use getpass (no asterisks shown)
        return getpass.getpass(prompt)


# -----------------------
#   SIGNUP FUNCTION
# -----------------------

def signup():
    print("\n--- SIGNUP ---")
    users = load_users()

    # Prompt for username until a valid, non-existing one is provided
    while True:
        username = input("Enter username (5 lowercase letters) (or type 'back' 🔙 to return): ").strip()
        if username.lower() == "back":
            print("Returning to main menu.")
            return
        if not is_valid_username(username):
            print("❌ Username invalid! Must be exactly 5 lowercase letters.")
            print("\n")
            print("Please re-enter the username.")
            continue
        if username in users:
            print("\n")
            print("❌ Username already exists! Please choose a different username.")
            continue
        # valid username chosen
        break

    # Prompt for password until format is valid
    while True:
        password = input_password_mask("Enter password (exactly 8 chars: lower, UPPER, digit) (or type 'back' 🔙 to cancel): ")
        if password.lower() == "back":
            print("\nSignup cancelled. Returning to main menu.")
            return
        if not is_valid_password_format(password):
            print("\n❌ Password invalid! Must be exactly 8 chars and include lowercase, uppercase and digits.")
            print("\n")
            print("Please re-enter the password. This won't restart the signup.")
            continue

        # confirm
        password_confirm = input_password_mask("Confirm password: ")
        if password != password_confirm:
            print("\n❌ Passwords do not match. Please enter the password again.")
            continue
        # valid password and confirmed
        break

    # Salt + hash and save
    salt = generate_salt()
    hashed_pw = hash_password(password, salt)
    save_user(username, hashed_pw, salt)
    print("✅ Signup successful! User saved 😊.")


# -----------------------
#   SIGNIN FUNCTION
# -----------------------

def signin():
    print("\n--- SIGNIN ---")
    users = load_users()

    if not users:
        print("No users registered yet. Please signup first.")
        return

    # Prompt username until valid existing username or user types 'back'
    while True:
        username = input("Enter username (or type 'back' 🔙 to return): ").strip()
        if username.lower() == "back":
            print("\n")
            print("Returning to main menu🏠.")
            return
        # If the username is in the banned list, inform and return
        if username in load_banned():
            print("ur account is banned 😭")
            return
        if username not in users:
            print("❌ Username does not exist. Try again or type 'back' to return.🔙")
            continue
        # username exists -> proceed
        break

    stored_hash, salt = users[username]

    # Blocking stages: 3 attempts per stage, then block for times in block_times
    block_times = [5, 10, 15, 20]  # seconds

    for block in block_times:
        attempts_left = 3
        while attempts_left > 0:
            # Keep prompting password until format is valid (these format errors DO NOT consume attempts)
            while True:
                password = input_password_mask(f"Enter password (attempts left {attempts_left}) : ")
                # If user wants to cancel signin and go back to main menu quickly:
                if password.lower() == "back":
                    print("Returning to main menu.")
                    return
                if not is_valid_password_format(password):
                    # Inform and re-prompt password only (no attempt consumed)
                    print("\n")
                    print("❌ Password format invalid. It must be exactly 8 chars and include lowercase, uppercase and digits.")
                    print("\n")
                    print("Please re-enter the password (this won't count as an attempt).")
                    continue
                # password format valid -> break to check correctness
                break

            # Now we have a properly formatted password; check it (this consumes an attempt if incorrect)
            hashed_pw = hash_password(password, salt)
            if hashed_pw == stored_hash:
                print("✅ Login successful! Welcome,", username ,  "Happy to see you again! ❤️‍🔥")
                while True:    
                    print("press EXIT to leave")
                    choice = input("Your choice: ").strip()
                    if choice.lower() == "exit":
                        print("Exiting... Goodbye!")
                        return
                    else:
                        print("\n")
                        print("Invalid choice PLEASE TYPE EXIT TO LEAVE")
            
            else:
                attempts_left -= 1
                if attempts_left > 0:
                    print(f"❌ Incorrect password. You have {attempts_left} attempt(s) left in this stage.")
                else:
                    print("\n")
                    print("❌ Incorrect password. No attempts left in this stage.")

        # If we reach here, the 3 attempts for this stage have been used => block
        print("\n")
        print(f"⛔ Too many attempts in this stage. Blocking for {block} seconds...")
        time.sleep(block)
        # proceed to next stage (with same logic). After final stage exhausted, will ban.

    # After all stages exhausted -> ban: remove credentials and add to banned list
    remove_user_from_password_file(username)
    append_banned(username, stored_hash, salt)
    print("\n")
    print("🚫 Account permanently banned due to repeated failed login attempts.")
    # The user entry was removed from the password file and added to the banned list


# -----------------------
#   MAIN PROGRAM LOOP
# -----------------------

def main():
    while True:
        print("\n======================")
        print("   AUTHENTICATION APP ")
        print("======================")
        print("1. Signup")
        print("2. Signin")
        print("3. Exit")

        choice = input("Your choice: ").strip()

        if choice == "1":
            signup()
        elif choice == "2":
            signin()
        elif choice == "3":
            print("Exiting... Goodbye!")
            break
        else:
            print("Invalid choice.")


# Run the program
if __name__ == "__main__":
    main()
