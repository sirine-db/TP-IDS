#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <math.h>

/* -------------------------
   SHA-256 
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
    ctx->data[63] = (unsigned char)(ctx->bitlen);
    ctx->data[62] = (unsigned char)(ctx->bitlen >> 8);
    ctx->data[61] = (unsigned char)(ctx->bitlen >> 16);
    ctx->data[60] = (unsigned char)(ctx->bitlen >> 24);
    ctx->data[59] = (unsigned char)(ctx->bitlen >> 32);
    ctx->data[58] = (unsigned char)(ctx->bitlen >> 40);
    ctx->data[57] = (unsigned char)(ctx->bitlen >> 48);
    ctx->data[56] = (unsigned char)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);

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

/* -------------------------
   Structures et fonctions pour le cracker
   ------------------------- */

typedef struct {
    char username[6];
    char hash_hex[65];
    char salt[6];
    int cracked;  // 0 = non cracke, 1 = cracke
    char password[9];  // Mot de passe trouve
} CrackEntry;

/* Lire le fichier password.txt */
int load_crack_entries(const char *filename, CrackEntry *entries, int max_entries) {
    FILE *f = fopen(filename, "r");
    if (!f) {
        printf("Fichier %s introuvable!\n", filename);
        return 0;
    }
    
    int count = 0;
    char line[256];
    
    while (fgets(line, sizeof(line), f) && count < max_entries) {
        if (sscanf(line, "%5[^:]:%64[^:]:%5s", 
                  entries[count].username,
                  entries[count].hash_hex,
                  entries[count].salt) == 3) {
            entries[count].cracked = 0;
            entries[count].password[0] = '\0';
            count++;
        }
    }
    
    fclose(f);
    return count;
}

/* Fonction pour generer la combinaison suivante */
int next_combination(char *current, const char *charset, int length) {
    int base = strlen(charset);
    int i = length - 1;
    
    while (i >= 0) {
        char *pos = strchr(charset, current[i]);
        if (pos == NULL) {
            current[i] = charset[0];
            return 0;
        }
        
        int index = pos - charset;
        if (index < base - 1) {
            current[i] = charset[index + 1];
            return 1;
        } else {
            current[i] = charset[0];
            i--;
        }
    }
    return 0;
}

/* Fonction pour calculer le hash SHA256(password + salt) */
void compute_hash_with_salt(const char *password, const char *salt, char *hash_output) {
    char combined[256];
    snprintf(combined, sizeof(combined), "%s%s", password, salt);
    sha256_hex(combined, hash_output);
}

/* -------------------------
   Affichage des combinaisons testees 
   ------------------------- */
void display_combination(const char *username, const char *password, 
                        unsigned long long attempt, time_t start_time) {
    time_t current_time = time(NULL);
    double elapsed = difftime(current_time, start_time);
    
    printf("\r[%lld] Testing: %s:%s | Temps: %.1fs | Vitesse: %.0f essais/s", 
           attempt, username, password, elapsed,
           attempt / (elapsed > 0 ? elapsed : 1));
    fflush(stdout);
}

/* -------------------------
   Attaque 1: Sans connaître ni username ni password
   ------------------------- */
void brute_force_unknown_all(const char *filename) {
    printf("\n=========================================\n");
    printf("ATTAQUE 1: Sans connaitre ni username ni password\n");
    printf("=========================================\n");
    
    // Charger les entrees du fichier
    CrackEntry entries[100];
    int entry_count = load_crack_entries(filename, entries, 100);
    
    if (entry_count == 0) {
        printf("Aucune entree trouvee dans le fichier.\n");
        return;
    }
    
    printf("Entrees chargees: %d\n", entry_count);
    
    // Caracteres possibles selon vos specifications
    const char *lowercase = "abcdefghijklmnopqrstuvwxyz";
    const char *uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *digits = "0123456789";
    const char *special = "@#$&";
    
    // Charset pour username
    char username_charset[62];
    int pos = 0;
    for (int i = 0; lowercase[i]; i++) username_charset[pos++] = lowercase[i];
    for (int i = 0; uppercase[i]; i++) username_charset[pos++] = uppercase[i];
    for (int i = 0; digits[i]; i++) username_charset[pos++] = digits[i];
    username_charset[pos] = '\0';
    
    // Charset pour password
    char password_charset[66];
    pos = 0;
    for (int i = 0; lowercase[i]; i++) password_charset[pos++] = lowercase[i];
    for (int i = 0; uppercase[i]; i++) password_charset[pos++] = uppercase[i];
    for (int i = 0; digits[i]; i++) password_charset[pos++] = digits[i];
    for (int i = 0; special[i]; i++) password_charset[pos++] = special[i];
    password_charset[pos] = '\0';
    
    int username_len = strlen(username_charset);
    int password_len = strlen(password_charset);
    
    unsigned long long total_usernames = (unsigned long long)pow(username_len, 5);
    unsigned long long total_passwords = (unsigned long long)pow(password_len, 8);
    unsigned long long total_combos = total_usernames * total_passwords;
    
    printf("\nConfiguration de l'attaque:\n");
    printf("  Username: 5 caracteres parmi %d possibilites\n", username_len);
    printf("  Password: 8 caracteres parmi %d possibilites\n", password_len);
    printf("  Total: %.2e combinaisons\n", (double)total_combos);
    printf("\nDemarrage de l'attaque...\n");
    
    // Variables pour le brute force
    char current_username[6] = {0};
    char current_password[9] = {0};
    unsigned long long attempts = 0;
    int accounts_cracked = 0;
    time_t start_time = time(NULL);
    
    // Initialiser avec la premiere combinaison
    for (int i = 0; i < 5; i++) current_username[i] = username_charset[0];
    current_username[5] = '\0';
    
    for (int i = 0; i < 8; i++) current_password[i] = password_charset[0];
    current_password[8] = '\0';
    
    printf("\n[STATUT] Recherche en cours...\n");
    printf("Appuyez sur Ctrl+C pour arreter.\n");
    
    // Compteur pour affichage periodique
    unsigned long long display_counter = 0;
    
    do {
        do {
            attempts++;
            display_counter++;
            
            // Afficher la combinaison testee toutes les 1000 essais
            if (display_counter % 1000 == 0) {
                display_combination(current_username, current_password, attempts, start_time);
            }
            
            // Pour chaque entree dans le fichier
            for (int i = 0; i < entry_count; i++) {
                // Si deja cracke, on passe
                if (entries[i].cracked) continue;
                
                // Verifier si le username correspond
                if (strcmp(current_username, entries[i].username) == 0) {
                    // Calculer le hash pour cette combinaison
                    char test_hash[65];
                    compute_hash_with_salt(current_password, entries[i].salt, test_hash);
                    
                    // Verifier si le hash correspond
                    if (strcmp(test_hash, entries[i].hash_hex) == 0) {
                        time_t current_time = time(NULL);
                        double elapsed = difftime(current_time, start_time);
                        
                        printf("\n\n[SUCCES] Compte cracke!\n");
                        printf("  Username: %s\n", current_username);
                        printf("  Password: %s\n", current_password);
                        printf("  Salt: %s\n", entries[i].salt);
                        printf("  Essais: %llu\n", attempts);
                        printf("  Temps: %.1f secondes\n", elapsed);
                        printf("  Vitesse: %.0f essais/seconde\n", attempts / (elapsed > 0 ? elapsed : 1));
                        printf("  Comptes crackes: %d/%d\n", accounts_cracked + 1, entry_count);
                        
                        // Marquer comme cracke
                        entries[i].cracked = 1;
                        strcpy(entries[i].password, current_password);
                        accounts_cracked++;
                        
                        // Si tous les comptes sont crackes, on arrête
                        if (accounts_cracked == entry_count) {
                            printf("\n[TERMINE] Tous les comptes ont ete crackes!\n");
                            goto finish;
                        }
                        break;
                    }
                }
            }
            
        } while (next_combination(current_password, password_charset, 8));
        
        // Reinitialiser le password pour le prochain username
        for (int i = 0; i < 8; i++) current_password[i] = password_charset[0];
        current_password[8] = '\0';
        
    } while (next_combination(current_username, username_charset, 5));
    
finish:
    time_t end_time = time(NULL);
    double total_elapsed = difftime(end_time, start_time);
    
    printf("\n=========================================\n");
    printf("RESUME DE L'ATTAQUE\n");
    printf("=========================================\n");
    printf("Temps total: %.1f secondes\n", total_elapsed);
    printf("Essais totaux: %llu\n", attempts);
    printf("Vitesse moyenne: %.0f essais/seconde\n", 
           attempts / (total_elapsed > 0 ? total_elapsed : 1));
    printf("Comptes crackes: %d/%d\n", accounts_cracked, entry_count);
    
    if (accounts_cracked > 0) {
        printf("\nComptes crackes:\n");
        printf("----------------\n");
        for (int i = 0; i < entry_count; i++) {
            if (entries[i].cracked) {
                printf("  %s -> %s\n", entries[i].username, entries[i].password);
            }
        }
    }
    
    if (accounts_cracked < entry_count) {
        printf("\nComptes non crackes:\n");
        printf("--------------------\n");
        for (int i = 0; i < entry_count; i++) {
            if (!entries[i].cracked) {
                printf("  %s (salt: %s)\n", entries[i].username, entries[i].salt);
            }
        }
    }
}

/* -------------------------
   Attaque 2: En connaissant le username
   ------------------------- */
void brute_force_known_username(const char *filename, const char *target_username) {
    printf("\n=========================================\n");
    printf("ATTAQUE 2: Avec username connu: %s\n", target_username);
    printf("=========================================\n");
    
    // Charger les entrees
    CrackEntry entries[100];
    int entry_count = load_crack_entries(filename, entries, 100);
    
    if (entry_count == 0) {
        printf("Aucune entree trouvee dans le fichier.\n");
        return;
    }
    
    // Trouver l'entree avec le username cible
    CrackEntry *target_entry = NULL;
    for (int i = 0; i < entry_count; i++) {
        if (strcmp(entries[i].username, target_username) == 0) {
            target_entry = &entries[i];
            break;
        }
    }
    
    if (!target_entry) {
        printf("Username '%s' non trouve dans le fichier.\n", target_username);
        return;
    }
    
    if (target_entry->cracked) {
        printf("Ce compte est deja cracke: %s -> %s\n", 
               target_entry->username, target_entry->password);
        return;
    }
    
    printf("Informations trouvees:\n");
    printf("  Username: %s\n", target_entry->username);
    printf("  Salt: %s\n", target_entry->salt);
    printf("  Hash: %s\n", target_entry->hash_hex);
    
    // Charset pour password
    const char *lowercase = "abcdefghijklmnopqrstuvwxyz";
    const char *uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *digits = "0123456789";
    const char *special = "@#$&";
    
    // Construire le charset pour password
    char password_charset[66];
    int pos = 0;
    for (int i = 0; lowercase[i]; i++) password_charset[pos++] = lowercase[i];
    for (int i = 0; uppercase[i]; i++) password_charset[pos++] = uppercase[i];
    for (int i = 0; digits[i]; i++) password_charset[pos++] = digits[i];
    for (int i = 0; special[i]; i++) password_charset[pos++] = special[i];
    password_charset[pos] = '\0';
    
    int charset_size = strlen(password_charset);
    unsigned long long total_combos = (unsigned long long)pow(charset_size, 8);
    
    printf("\nConfiguration de l'attaque:\n");
    printf("  Password: 8 caracteres parmi %d possibilites\n", charset_size);
    printf("  Espace de recherche: %llu combinaisons\n", total_combos);
    printf("\nDemarrage de l'attaque...\n");
    
    // Variables pour le brute force
    char current_password[9] = {0};
    unsigned long long attempts = 0;
    int found = 0;
    time_t start_time = time(NULL);
    
    // Initialiser avec la premiere combinaison
    for (int i = 0; i < 8; i++) current_password[i] = password_charset[0];
    current_password[8] = '\0';
    
    printf("\n[STATUT] Test des combinaisons...\n");
    
    // Compteur pour affichage
    unsigned long long display_counter = 0;
    
    do {
        attempts++;
        display_counter++;
        
        // Afficher la combinaison testee toutes les 100 essais
        if (display_counter % 100 == 0) {
            time_t current_time = time(NULL);
            double elapsed = difftime(current_time, start_time);
            
            // Calculer la progression
            double progress = (double)attempts / total_combos * 100;
            if (progress > 100) progress = 100;
            
            printf("\r[%lld] Testing: %s | Progress: %.4f%% | Time: %.1fs | Speed: %.0f/s", 
                   attempts, current_password, progress, elapsed,
                   attempts / (elapsed > 0 ? elapsed : 1));
            fflush(stdout);
        }
        
        // Calculer le hash pour cette combinaison
        char test_hash[65];
        compute_hash_with_salt(current_password, target_entry->salt, test_hash);
        
        // Verifier si le hash correspond
        if (strcmp(test_hash, target_entry->hash_hex) == 0) {
            found = 1;
            break;
        }
        
    } while (next_combination(current_password, password_charset, 8));
    
    printf("\n\n");
    
    if (found) {
        time_t end_time = time(NULL);
        double elapsed = difftime(end_time, start_time);
        
        printf("[SUCCES] Password trouve!\n");
        printf("  Username: %s\n", target_username);
        printf("  Password: %s\n", current_password);
        printf("  Salt: %s\n", target_entry->salt);
        printf("  Essais: %llu\n", attempts);
        printf("  Temps: %.1f secondes\n", elapsed);
        printf("  Vitesse: %.0f essais/seconde\n", attempts / (elapsed > 0 ? elapsed : 1));
        
        // Sauvegarder le resultat
        target_entry->cracked = 1;
        strcpy(target_entry->password, current_password);
    } else {
        printf("[ECHEC] Password non trouve apres %llu essais\n", attempts);
        printf("  Temps ecoule: %.1f secondes\n", difftime(time(NULL), start_time));
        printf("  Pourcentage explore: %.6f%%\n", 
              (double)attempts / total_combos * 100);
    }
}

/* -------------------------
   Menu principal
   ------------------------- */
void cracker_menu() {
    printf("\n=========================================\n");
    printf("    CRACKER DE MOTS DE PASSE - TP 2\n");
    printf("  Systeme d'authentification avec SHA256\n");
    printf("=========================================\n");
    
    while (1) {
        printf("\nOptions disponibles:\n");
        printf("1. Attaque sans connaitre ni username ni password\n");
        printf("2. Attaque en connaissant le username\n");
        printf("3. Afficher les utilisateurs du systeme\n");
        printf("4. Quitter\n");
        printf("\nVotre choix [1-4]: ");
        
        char input[256];
        if (!fgets(input, sizeof(input), stdin)) {
            printf("Erreur de saisie.\n");
            continue;
        }
        
        // Supprimer le newline
        input[strcspn(input, "\n")] = 0;
        
        if (strcmp(input, "1") == 0) {
            brute_force_unknown_all("password.txt");
        }
        else if (strcmp(input, "2") == 0) {
            char username[256];
            printf("Entrez le username a cracker (5 caracteres): ");
            if (!fgets(username, sizeof(username), stdin)) {
                printf("Erreur de saisie.\n");
                continue;
            }
            username[strcspn(username, "\n")] = 0;
            
            if (strlen(username) != 5) {
                printf("Le username doit faire exactement 5 caracteres.\n");
                continue;
            }
            
            brute_force_known_username("password.txt", username);
        }
        else if (strcmp(input, "3") == 0) {
            printf("\n=== Liste des utilisateurs dans password.txt ===\n");
            CrackEntry entries[100];
            int count = load_crack_entries("password.txt", entries, 100);
            
            if (count == 0) {
                printf("Aucun utilisateur trouve.\n");
            } else {
                printf("%-10s %-10s %-20s %-64s\n", "Username", "Salt", "Status", "Hash (tronque)");
                printf("%-10s %-10s %-20s %-64s\n", "--------", "----", "------", "--------------");
                for (int i = 0; i < count; i++) {
                    char status[20];
                    if (entries[i].cracked) {
                        snprintf(status, sizeof(status), "Cracke: %s", entries[i].password);
                    } else {
                        strcpy(status, "Non cracke");
                    }
                    
                    // Tronquer le hash pour l'affichage
                    char truncated_hash[20];
                    strncpy(truncated_hash, entries[i].hash_hex, 16);
                    truncated_hash[16] = '\0';
                    strcat(truncated_hash, "...");
                    
                    printf("%-10s %-10s %-20s %-64s\n", 
                          entries[i].username, 
                          entries[i].salt,
                          status,
                          truncated_hash);
                }
                printf("\nTotal: %d utilisateur(s)\n", count);
            }
        }
        else if (strcmp(input, "4") == 0 || strcasecmp(input, "exit") == 0) {
            printf("Au revoir !\n");
            break;
        }
        else {
            printf("Choix invalide. Veuillez entrer 1, 2, 3 ou 4.\n");
        }
    }
}

/* -------------------------
   Main
   ------------------------- */
int main() {
    printf("Initialisation du cracker...\n");
    
    // Verifier si le fichier password.txt existe
    FILE *test = fopen("password.txt", "r");
    if (!test) {
        printf("ATTENTION: Fichier password.txt non trouve!\n");
        printf("Assurez-vous d'avoir execute l'application d'authentification\n");
        printf("et d'avoir cree des comptes avec 'signup'.\n");
        printf("\nVoulez-vous continuer malgre tout ? (o/n): ");
        
        char response[10];
        fgets(response, sizeof(response), stdin);
        if (response[0] != 'o' && response[0] != 'O') {
            printf("Arret du programme.\n");
            return 1;
        }
    } else {
        fclose(test);
    }
    
    cracker_menu();
    return 0;
}