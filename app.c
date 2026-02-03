/* app.c
   Authentication app (signup / signin / exit)
   - Username: exactly 5 lowercase letters
   - Password: exactly 8 chars; at least one lower, one UPPER, one digit
   - Salt: 5-digit random numeric string
   - Password storage: username:sha256hex(password+salt):salt
   - Banning after repeated failed attempts
   - Masked password input with '*' (Windows & Unix)
   - No external libraries required (SHA-256 impl included)
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <process.h>   

#ifdef _WIN32
  #include <conio.h>
  #include <windows.h>
  #define SLEEP_SECONDS(s) Sleep((s)*1000)
#else
  #include <termios.h>
  #include <unistd.h>
  #define SLEEP_SECONDS(s) sleep(s)
#endif

/* -------------------------
   Small SHA-256 implementation (public domain style)
   This is a straightforward implementation sufficient for our needs.
   ------------------------- */

typedef unsigned int uint32;
typedef unsigned long long uint64;

#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

typedef struct {
    unsigned char data[64];
    uint32 datalen;
    unsigned long long bitlen;
    uint32 state[8];
} SHA256_CTX;

static const uint32 k[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

void sha256_transform(SHA256_CTX *ctx, const unsigned char data[]) {
    uint32 a,b,c,d,e,f,g,h,i,j,t1,t2,m[64];
    for (i=0,j=0; i<16; ++i, j+=4)
        m[i] = ((uint32)data[j] << 24) | ((uint32)data[j+1] << 16) | ((uint32)data[j+2] << 8) | ((uint32)data[j+3]);
    for ( ; i<64; ++i)
        m[i] = SIG1(m[i-2]) + m[i-7] + SIG0(m[i-15]) + m[i-16];

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i=0; i<64; ++i) {
        t1 = h + EP1(e) + CH(e,f,g) + k[i] + m[i];
        t2 = EP0(a) + MAJ(a,b,c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void sha256_init(SHA256_CTX *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

void sha256_update(SHA256_CTX *ctx, const unsigned char data[], size_t len) {
    uint32 i;
    for (i=0; i<len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, unsigned char hash[]) {
    uint32 i = ctx->datalen;

    // Pad whatever data is left in the buffer.
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56)
            ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64)
            ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += ctx->datalen * 8;
    // Append to the padding the total message's length in bits and transform.
    ctx->data[63] = (unsigned char)(ctx->bitlen);
    ctx->data[62] = (unsigned char)(ctx->bitlen >> 8);
    ctx->data[61] = (unsigned char)(ctx->bitlen >> 16);
    ctx->data[60] = (unsigned char)(ctx->bitlen >> 24);
    ctx->data[59] = (unsigned char)(ctx->bitlen >> 32);
    ctx->data[58] = (unsigned char)(ctx->bitlen >> 40);
    ctx->data[57] = (unsigned char)(ctx->bitlen >> 48);
    ctx->data[56] = (unsigned char)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);

    // Since this implementation uses little endian byte ordering and SHA uses big endian,
    // reverse all the bytes when copying the final state to the output hash.
    for (i=0; i<4; ++i) {
        hash[i]      = (unsigned char)((ctx->state[0] >> (24 - i * 8)) & 0x000000ff);
        hash[i + 4]  = (unsigned char)((ctx->state[1] >> (24 - i * 8)) & 0x000000ff);
        hash[i + 8]  = (unsigned char)((ctx->state[2] >> (24 - i * 8)) & 0x000000ff);
        hash[i + 12] = (unsigned char)((ctx->state[3] >> (24 - i * 8)) & 0x000000ff);
        hash[i + 16] = (unsigned char)((ctx->state[4] >> (24 - i * 8)) & 0x000000ff);
        hash[i + 20] = (unsigned char)((ctx->state[5] >> (24 - i * 8)) & 0x000000ff);
        hash[i + 24] = (unsigned char)((ctx->state[6] >> (24 - i * 8)) & 0x000000ff);
        hash[i + 28] = (unsigned char)((ctx->state[7] >> (24 - i * 8)) & 0x000000ff);
    }
}

/* -------------------------
   Utility functions
   ------------------------- */

void bytes_to_hex(const unsigned char *bytes, size_t len, char *out_hex) {
    static const char hexchars[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out_hex[i*2] = hexchars[(bytes[i] >> 4) & 0xF];
        out_hex[i*2 + 1] = hexchars[bytes[i] & 0xF];
    }
    out_hex[len*2] = '\0';
}

void sha256_hex(const char *input, char *out_hex) {
    SHA256_CTX ctx;
    unsigned char digest[32];
    sha256_init(&ctx);
    sha256_update(&ctx, (const unsigned char*)input, strlen(input));
    sha256_final(&ctx, digest);
    bytes_to_hex(digest, 32, out_hex);
}

/* Generate a 5-digit salt string ("10000" .. "99999") */
void generate_salt(char *salt_out) {
    int s = rand() % 90000 + 10000; // 10000..99999
    sprintf(salt_out, "%05d", s);
}

/* Validate username: exactly 5 lowercase letters */
int is_valid_username(const char *u) {
    if (!u) return 0;
    if ((int)strlen(u) != 5) return 0;
    for (int i=0;i<5;i++) if (!islower((unsigned char)u[i])) return 0;
    return 1;
}

/* Validate password: exactly 8 chars, at least 1 lower, 1 upper, 1 digit */
int is_valid_password_format(const char *p) {
    if (!p) return 0;
    if ((int)strlen(p) != 8) return 0;
    int has_lower = 0, has_upper = 0, has_digit = 0;
    for (int i=0;i<8;i++) {
        if (islower((unsigned char)p[i])) has_lower = 1;
        if (isupper((unsigned char)p[i])) has_upper = 1;
        if (isdigit((unsigned char)p[i])) has_digit = 1;
    }
    return has_lower && has_upper && has_digit;
}

/* Cross-platform masked input (shows '*' for each character),
   supports backspace. Returns malloc'd string (caller must free).
   If user types (case-insensitive) "back" and presses enter, returns "back". */
char *input_password_masked(const char *prompt) {
    printf("%s", prompt);
    fflush(stdout);

    char buffer[256];
    int pos = 0;

#ifdef _WIN32
    while (1) {
        int ch = _getch(); // returns int (not echoed)
        if (ch == 13 || ch == 10) { // Enter
            buffer[pos] = '\0';
            printf("\n");
            break;
        } else if (ch == 3) { // Ctrl-C
            buffer[pos] = '\0';
            printf("\n");
            break;
        } else if (ch == 8) { // Backspace
            if (pos > 0) {
                pos--;
                printf("\b \b");
                fflush(stdout);
            }
        } else if (ch == 0 || ch == 224) {
            // arrow or special key -> consume next
            int dummy = _getch();
            (void)dummy;
        } else {
            if (pos < (int)sizeof(buffer)-1) {
                buffer[pos++] = (char)ch;
                printf("*");
                fflush(stdout);
            }
        }
    }
#else
    // POSIX: disable echo
    struct termios oldt, newt;
    tcgetattr(STDIN_FILENO, &oldt);
    newt = oldt;
    newt.c_lflag &= ~(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    while (1) {
        int ch = getchar();
        if (ch == '\n' || ch == '\r' || ch == EOF) {
            buffer[pos] = '\0';
            printf("\n");
            break;
        } else if (ch == 127 || ch == 8) { // backspace (127 DEL)
            if (pos > 0) {
                pos--;
                // Move back, write space, move back
                printf("\b \b");
                fflush(stdout);
            }
        } else {
            if (pos < (int)sizeof(buffer)-1) {
                buffer[pos++] = (char)ch;
                printf("*");
                fflush(stdout);
            }
        }
    }

    // restore terminal
    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
#endif

    char *out = (char*)malloc(pos+1);
    if (!out) {
        fprintf(stderr, "Memory error\n");
        exit(1);
    }
    strcpy(out, buffer);
    return out;
}

/* Load users from password.txt into dynamic arrays.
   Format per line: username:hash:salt
   Return number of users loaded. Arrays are allocated (caller must free) */
typedef struct {
    char *username;
    char *hash_hex;
    char *salt;
} user_entry;

user_entry *load_users(int *out_count) {
    *out_count = 0;
    FILE *f = fopen("password.txt", "r");
    if (!f) return NULL;
    user_entry *arr = NULL;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        // strip newline
        char *p = strchr(line, '\n'); if (p) *p = '\0';
        if (line[0] == '\0') continue;
        // parse
        char *part1 = strtok(line, ":");
        char *part2 = strtok(NULL, ":");
        char *part3 = strtok(NULL, ":");
        if (!part1 || !part2 || !part3) continue;
        arr = (user_entry*)realloc(arr, sizeof(user_entry)*((*out_count)+1));
        arr[*out_count].username = strdup(part1);
        arr[*out_count].hash_hex = strdup(part2);
        arr[*out_count].salt = strdup(part3);
        (*out_count)++;
    }
    fclose(f);
    return arr;
}

/* Free array from load_users */
void free_users(user_entry *arr, int count) {
    if (!arr) return;
    for (int i=0;i<count;i++) {
        free(arr[i].username);
        free(arr[i].hash_hex);
        free(arr[i].salt);
    }
    free(arr);
}

/* Check if username is banned (in banned.txt). Accepts lines that are username or username:hash:salt */
int is_banned(const char *username) {
    FILE *f = fopen("banned.txt", "r");
    if (!f) return 0;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = strchr(line, '\n'); if (p) *p = '\0';
        if (line[0] == '\0') continue;
        // take prefix up to colon
        char tmp[1024];
        strncpy(tmp, line, sizeof(tmp)-1);
        tmp[sizeof(tmp)-1] = '\0';
        char *c = strchr(tmp, ':');
        if (c) *c = '\0';
        if (strcmp(tmp, username) == 0) {
            found = 1; break;
        }
    }
    fclose(f);
    return found;
}

/* Append banned: write username:hash:salt if provided, else only username */
void append_banned(const char *username, const char *hash_hex, const char *salt) {
    FILE *f = fopen("banned.txt", "a");
    if (!f) {
        fprintf(stderr, "Could not open banned.txt for appending\n");
        return;
    }
    if (hash_hex && salt) {
        fprintf(f, "%s:%s:%s\n", username, hash_hex, salt);
    } else {
        fprintf(f, "%s\n", username);
    }
    fclose(f);
}

/* Remove user from password.txt (rewrite file without that user) */
void remove_user_from_password_file(const char *username) {
    FILE *f = fopen("password.txt", "r");
    if (!f) return; // nothing to remove
    FILE *tmp = fopen("password.tmp", "w");
    if (!tmp) { fclose(f); return; }
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char tmpline[1024];
        strcpy(tmpline, line);
        char *p = strchr(tmpline, '\n'); if (p) *p = '\0';
        if (tmpline[0] == '\0') continue;
        char *part1 = strtok(tmpline, ":");
        if (!part1) continue;
        if (strcmp(part1, username) != 0) {
            fputs(line, tmp);
        }
    }
    fclose(f);
    fclose(tmp);
    // replace
    remove("password.bak");
    rename("password.txt", "password.bak");
    rename("password.tmp", "password.txt");
    // optionally remove backup
    // remove("password.bak");
}

/* Save a user to password.txt in format username:hash:salt */
void save_user_to_file(const char *username, const char *hash_hex, const char *salt) {
    FILE *f = fopen("password.txt", "a");
    if (!f) {
        fprintf(stderr, "Could not open password.txt for append\n");
        return;
    }
    fprintf(f, "%s:%s:%s\n", username, hash_hex, salt);
    fclose(f);
}

/* Helper: trim newline from fgets */
void trim_newline(char *s) {
    char *p = strchr(s, '\n'); if (p) *p = '\0';
    p = strchr(s, '\r'); if (p) *p = '\0';
}

/* -------------------------
   Signup function
   ------------------------- */
void signup_flow() {
    printf("\n--- SIGNUP ---\n");
    int user_count = 0;
    user_entry *users = load_users(&user_count);

    char username[256];
    while (1) {
        printf("Enter username (5 lowercase letters) (or type 'back' to return): ");
        if (!fgets(username, sizeof(username), stdin)) {
            printf("\nInput error. Returning.\n");
            if (users) free_users(users, user_count);
            return;
        }
        trim_newline(username);
        if (strcasecmp(username, "back") == 0) {
            printf("Returning to main menu.\n");
            if (users) free_users(users, user_count);
            return;
        }
        if (!is_valid_username(username)) {
            printf(" Username invalid! Must be exactly 5 lowercase letters.\n");
            continue;
        }
        // check uniqueness
        int exists = 0;
        for (int i=0;i<user_count;i++) {
            if (strcmp(users[i].username, username) == 0) { exists = 1; break; }
        }
        if (exists) {
            printf(" Username already exists. Choose a different username.\n");
            continue;
        }
        break;
    }

    // read password (masked)
    while (1) {
        char *pw = input_password_masked("Enter password (exactly 8 chars: lower, UPPER, digit) (or type 'back' to cancel): ");
        if (!pw) { printf("Input error\n"); if (users) free_users(users, user_count); return; }
        if (strcasecmp(pw, "back") == 0) {
            free(pw);
            printf("Signup cancelled. Returning to main menu.\n");
            if (users) free_users(users, user_count);
            return;
        }
        if (!is_valid_password_format(pw)) {
            printf("Password invalid! Must be exactly 8 chars and include lower, UPPER and digit.\n");
            free(pw);
            continue;
        }
        char *pw_confirm = input_password_masked("Confirm password: ");
        if (!pw_confirm) { free(pw); if (users) free_users(users, user_count); return; }
        if (strcmp(pw, pw_confirm) != 0) {
            printf(" Passwords do not match. Please try again.\n");
            free(pw); free(pw_confirm);
            continue;
        }
        // OK
        // generate salt, hash password+salt
        char salt[8];
        generate_salt(salt);
        size_t combined_len = strlen(pw) + strlen(salt) + 1;
        char *combined = (char*)malloc(combined_len);
        sprintf(combined, "%s%s", pw, salt);
        char hash_hex[65];
        sha256_hex(combined, hash_hex);
        // save
        save_user_to_file(username, hash_hex, salt);
        printf("Signup successful! User saved.\n");
        free(combined);
        free(pw); free(pw_confirm);
        if (users) free_users(users, user_count);
        return;
    }
}

/* -------------------------
   Signin function
   ------------------------- */
void signin_flow() {
    printf("\n--- SIGNIN ---\n");
    int user_count = 0;
    user_entry *users = load_users(&user_count);
    if (!users || user_count == 0) {
        printf("No users registered yet. Please signup first.\n");
        if (users) free_users(users, user_count);
        return;
    }

    char username[256];
    while (1) {
        printf("Enter username (or type 'back' to return): ");
        if (!fgets(username, sizeof(username), stdin)) {
            printf("Input error. Returning.\n");
            if (users) free_users(users, user_count);
            return;
        }
        trim_newline(username);
        if (strcasecmp(username, "back") == 0) {
            printf("Returning to main menu.\n");
            if (users) free_users(users, user_count);
            return;
        }
        if (is_banned(username)) {
            printf("ur account is banned \n");
            if (users) free_users(users, user_count);
            return;
        }
        int idx = -1;
        for (int i=0;i<user_count;i++) if (strcmp(users[i].username, username) == 0) { idx = i; break; }
        if (idx == -1) {
            printf("Username does not exist. Try again or type 'back' to return.\n");
            continue;
        }
        // proceed with found user at idx
        char stored_hash[65];
        char stored_salt[16];
        strncpy(stored_hash, users[idx].hash_hex, sizeof(stored_hash)-1); stored_hash[64] = '\0';
        strncpy(stored_salt, users[idx].salt, sizeof(stored_salt)-1); stored_salt[15] = '\0';

        int block_times[] = {5, 10, 15, 20};
        int stages = sizeof(block_times)/sizeof(block_times[0]);
        int banned = 0;
        for (int stage=0; stage<stages; ++stage) {
            int attempts_left = 3;
            while (attempts_left > 0) {
                char prompt[128];
                snprintf(prompt, sizeof(prompt), "Enter password (attempts left %d) (or type 'back' to return): ", attempts_left);
                char *pw = input_password_masked(prompt);
                if (!pw) { printf("Input error\n"); if (users) free_users(users, user_count); return; }
                if (strcasecmp(pw, "back") == 0) {
                    free(pw);
                    printf("Returning to main menu.\n");
                    if (users) free_users(users, user_count);
                    return;
                }
                if (!is_valid_password_format(pw)) {
                    printf(" Password format invalid. It must be exactly 8 chars and include lower, UPPER and digit.\n");
                    free(pw);
                    continue; // format errors don't consume attempts
                }
                // compute hash of pw + salt
                size_t combined_len = strlen(pw) + strlen(stored_salt) + 1;
                char *combined = (char*)malloc(combined_len);
                sprintf(combined, "%s%s", pw, stored_salt);
                char computed_hash[65];
                sha256_hex(combined, computed_hash);
                free(combined);

                if (strcmp(computed_hash, stored_hash) == 0) {
                    printf(" Login successful! Welcome, %s. Happy to see you again! \n", username);
                    // simple loop until user types EXIT
                    while (1) {
                        char choice[256];
                        printf("Type EXIT to logout and return to main menu: ");
                        if (!fgets(choice, sizeof(choice), stdin)) break;
                        trim_newline(choice);
                        if (strcasecmp(choice, "exit") == 0) {
                            printf("Exiting... Goodbye!\n");
                            free(pw);
                            if (users) free_users(users, user_count);
                            return;
                        } else {
                            printf("Invalid choice. PLEASE TYPE EXIT TO LEAVE\n");
                        }
                    }
                    free(pw);
                    if (users) free_users(users, user_count);
                    return;
                } else {
                    attempts_left--;
                    if (attempts_left > 0) {
                        printf("Incorrect password. You have %d attempt(s) left in this stage.\n", attempts_left);
                    } else {
                        printf("Incorrect password. No attempts left in this stage.\n");
                    }
                }
                free(pw);
            } // attempts for this stage used
            // block before next stage
            printf("\nToo many attempts in this stage. Blocking for %d seconds...\n", block_times[stage]);
            SLEEP_SECONDS(block_times[stage]);
        } // stages
        // all stages exhausted -> ban
        printf("\nAccount permanently banned due to repeated failed login attempts.\n");
        // remove user from password file and append to banned with stored hash and salt
        remove_user_from_password_file(username);
        append_banned(username, stored_hash, stored_salt);
        banned = 1;
        break;
    }

    if (users) free_users(users, user_count);
}

/* -------------------------
   Main loop
   ------------------------- */
int main() {
    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());
    while (1) {
        printf("\n======================\n");
        printf("   AUTHENTICATION APP \n");
        printf("======================\n");
        printf("1. Signup\n2. Signin\n3. Exit\n");
        printf("Your choice: ");
        char choice[16];
        if (!fgets(choice, sizeof(choice), stdin)) {
            printf("\nInput error. Exiting.\n");
            return 1;
        }
        trim_newline(choice);
        if (strcmp(choice, "1") == 0) {
            signup_flow();
        } else if (strcmp(choice, "2") == 0) {
            signin_flow();
        } else if (strcmp(choice, "3") == 0 || strcasecmp(choice, "exit") == 0) {
            printf("Exiting... Goodbye!\n");
            break;
        } else {
            printf("Invalid choice.\n");
        }
    }
    return 0;
}
