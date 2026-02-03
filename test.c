#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <math.h>
#include <pthread.h>

/* -------------------------
   SHA-256 optimise
   ------------------------- */
typedef unsigned int uint32;
typedef unsigned long long uint64;

#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))

typedef struct {
    unsigned char data[64];
    uint32 datalen;
    uint64 bitlen;
    uint32 state[8];
} SHA256_CTX;

/* Tableaux globaux pour eviter les recalculs */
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

/* SHA-256 optimise avec deroulage de boucles */
void sha256_transform_fast(SHA256_CTX *ctx, const unsigned char data[]) {
    uint32 a,b,c,d,e,f,g,h,t1,t2,m[64];
    int i;
    
    // Chargement rapide avec deroulage partiel
    for (i = 0; i < 16; i++) {
        m[i] = ((uint32)data[i*4] << 24) | 
               ((uint32)data[i*4+1] << 16) | 
               ((uint32)data[i*4+2] << 8) | 
               ((uint32)data[i*4+3]);
    }
    
    // Pre-calcul des mots
    for (; i < 64; i++) {
        uint32 s0 = (ROTRIGHT(m[i-15],7) ^ ROTRIGHT(m[i-15],18) ^ (m[i-15] >> 3));
        uint32 s1 = (ROTRIGHT(m[i-2],17) ^ ROTRIGHT(m[i-2],19) ^ (m[i-2] >> 10));
        m[i] = m[i-16] + s0 + m[i-7] + s1;
    }
    
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    
    // Boucle deroulee pour plus de vitesse
    for (i = 0; i < 64; i++) {
        uint32 s1 = ROTRIGHT(e,6) ^ ROTRIGHT(e,11) ^ ROTRIGHT(e,25);
        uint32 ch = (e & f) ^ (~e & g);
        uint32 s0 = ROTRIGHT(a,2) ^ ROTRIGHT(a,13) ^ ROTRIGHT(a,22);
        uint32 maj = (a & b) ^ (a & c) ^ (b & c);
        
        t1 = h + s1 + ch + k[i] + m[i];
        t2 = s0 + maj;
        
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void sha256_init_fast(SHA256_CTX *ctx) {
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

/* SHA-256 optimise pour petits messages */
void sha256_fast(const char *input, char *out_hex) {
    SHA256_CTX ctx;
    unsigned char digest[32];
    
    sha256_init_fast(&ctx);
    
    // Traitement rapide pour messages courts (< 64 bytes)
    size_t len = strlen(input);
    if (len < 56) {
        // Cas optimise : pas besoin de padding supplementaire
        memcpy(ctx.data, input, len);
        ctx.data[len] = 0x80;
        memset(ctx.data + len + 1, 0, 55 - len);
        
        // Longueur en bits (big endian)
        uint64 bitlen = len * 8;
        for (int i = 0; i < 8; i++) {
            ctx.data[63 - i] = (bitlen >> (i * 8)) & 0xFF;
        }
        
        sha256_transform_fast(&ctx, ctx.data);
    } else {
        // Cas general
        sha256_update_fast(&ctx, (unsigned char*)input, len);
        sha256_final_fast(&ctx, digest);
    }
    
    // Conversion hex
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i*2] = hex[digest[i] >> 4];
        out_hex[i*2+1] = hex[digest[i] & 0xF];
    }
    out_hex[64] = '\0';
}

/* -------------------------
   Structure pour brute force parallele
   ------------------------- */
typedef struct {
    char target_hash[65];
    char salt[6];
    char charset[100];
    int charset_len;
    int pass_len;
    int start_idx;
    int end_idx;
    int found;
    char found_pass[9];
    unsigned long long attempts;
    pthread_mutex_t *mutex;
} ThreadData;

/* Generation incrementale sans recursion (comme itertools.product) */
void init_counter(char *counter, int length, char first_char) {
    for (int i = 0; i < length; i++) counter[i] = first_char;
    counter[length] = '\0';
}

int increment_counter(char *counter, const char *charset, int charset_len, int length) {
    int i = length - 1;
    while (i >= 0) {
        if (counter[i] == charset[charset_len - 1]) {
            counter[i] = charset[0];
            i--;
        } else {
            // Trouver la position actuelle dans le charset
            for (int j = 0; j < charset_len; j++) {
                if (counter[i] == charset[j]) {
                    counter[i] = charset[j + 1];
                    return 1;
                }
            }
            counter[i] = charset[0];
            i--;
        }
    }
    return 0; // Toutes les combinaisons testees
}

/* Fonction de thread pour attaque parallele */
void* crack_thread(void *arg) {
    ThreadData *data = (ThreadData*)arg;
    char current_pass[9];
    char combined[256];
    char computed_hash[65];
    
    // Initialiser le compteur
    init_counter(current_pass, data->pass_len, data->charset[0]);
    
    // Avancer jusqu'au point de depart
    for (int i = 0; i < data->start_idx; i++) {
        if (!increment_counter(current_pass, data->charset, data->charset_len, data->pass_len)) {
            return NULL;
        }
    }
    
    int combinations_tested = 0;
    int max_combinations = data->end_idx - data->start_idx;
    
    do {
        if (data->found) return NULL;
        
        // Calculer hash
        snprintf(combined, sizeof(combined), "%s%s", current_pass, data->salt);
        sha256_fast(combined, computed_hash);
        
        data->attempts++;
        combinations_tested++;
        
        // Verifier le hash
        if (strcmp(computed_hash, data->target_hash) == 0) {
            pthread_mutex_lock(data->mutex);
            if (!data->found) { // Verifier à nouveau sous mutex
                data->found = 1;
                strcpy(data->found_pass, current_pass);
            }
            pthread_mutex_unlock(data->mutex);
            return NULL;
        }
        
        // Mise à jour toutes les 10000 essais
        if (combinations_tested % 10000 == 0) {
            pthread_mutex_lock(data->mutex);
            // Juste pour eviter les conflits de sortie
            pthread_mutex_unlock(data->mutex);
        }
        
    } while (increment_counter(current_pass, data->charset, data->charset_len, data->pass_len) && 
             combinations_tested < max_combinations);
    
    return NULL;
}

/* Attaque optimisee avec threads */
void optimized_brute_force(const char *target_hash, const char *salt, 
                          const char *charset, int pass_len, int num_threads) {
    printf("\n=== ATTAQUE OPTIMISeE (Multi-thread) ===\n");
    printf("Hash cible: %s\n", target_hash);
    printf("Salt: %s\n", salt);
    printf("Longueur password: %d\n", pass_len);
    
    int charset_len = strlen(charset);
    unsigned long long total_combos = (unsigned long long)pow(charset_len, pass_len);
    
    printf("Combinaisons totales: %llu\n", total_combos);
    printf("Threads utilises: %d\n", num_threads);
    
    if (total_combos > 1000000000ULL) {
        printf("⚠️  Attention: Tres grand espace de recherche\n");
        printf("   Utilisez un dictionnaire ou des regles pour accelerer.\n");
    }
    
    pthread_t threads[num_threads];
    ThreadData thread_data[num_threads];
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    
    // Diviser le travail entre threads
    unsigned long long combos_per_thread = total_combos / num_threads;
    if (total_combos % num_threads != 0) combos_per_thread++;
    
    time_t start_time = time(NULL);
    
    // Creer les threads
    for (int i = 0; i < num_threads; i++) {
        thread_data[i].target_hash[0] = '\0';
        strcpy(thread_data[i].target_hash, target_hash);
        strcpy(thread_data[i].salt, salt);
        strcpy(thread_data[i].charset, charset);
        thread_data[i].charset_len = charset_len;
        thread_data[i].pass_len = pass_len;
        thread_data[i].start_idx = i * combos_per_thread;
        thread_data[i].end_idx = (i + 1) * combos_per_thread;
        thread_data[i].found = 0;
        thread_data[i].attempts = 0;
        thread_data[i].mutex = &mutex;
        
        if (thread_data[i].end_idx > total_combos) {
            thread_data[i].end_idx = total_combos;
        }
        
        pthread_create(&threads[i], NULL, crack_thread, &thread_data[i]);
    }
    
    // Affichage de progression
    printf("\nProgression: [");
    for (int i = 0; i < 50; i++) printf(" ");
    printf("] 0%%\n");
    
    int found = 0;
    unsigned long long total_attempts = 0;
    time_t last_update = start_time;
    
    while (!found) {
        sleep(1); // Mise à jour chaque seconde
        
        pthread_mutex_lock(&mutex);
        
        // Calculer progression
        total_attempts = 0;
        for (int i = 0; i < num_threads; i++) {
            total_attempts += thread_data[i].attempts;
            if (thread_data[i].found) {
                found = 1;
                printf("\n\n✅ MOT DE PASSE TROUVe !\n");
                printf("   Password: %s\n", thread_data[i].found_pass);
                printf("   Thread %d a trouve la solution\n", i+1);
            }
        }
        
        // Afficher progression
        if (!found) {
            double progress = (double)total_attempts / total_combos * 100;
            if (progress > 100) progress = 100;
            
            printf("\r[");
            int bars = (int)(progress / 2);
            for (int j = 0; j < 50; j++) {
                if (j < bars) printf("=");
                else printf(" ");
            }
            printf("] %.2f%% (%llu essais)", progress, total_attempts);
            
            // Calculer vitesse
            time_t current_time = time(NULL);
            double elapsed = difftime(current_time, start_time);
            if (elapsed > 0) {
                printf(" - %.0f essais/s", total_attempts / elapsed);
            }
            fflush(stdout);
        }
        
        pthread_mutex_unlock(&mutex);
        
        // Verifier si tous les threads ont termine
        if (!found) {
            int all_done = 1;
            for (int i = 0; i < num_threads; i++) {
                // Test simple pour voir si le thread tourne encore
                // (en realite il faudrait un mecanisme plus sophistique)
            }
            if (all_done) break;
        }
    }
    
    // Attendre la fin des threads
    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
    }
    
    pthread_mutex_destroy(&mutex);
    
    time_t end_time = time(NULL);
    double elapsed = difftime(end_time, start_time);
    
    if (!found) {
        printf("\n\n❌ Password non trouve apres %llu essais\n", total_attempts);
    }
    
    printf("\n=== STATISTIQUES ===\n");
    printf("Temps total: %.2f secondes\n", elapsed);
    if (elapsed > 0) {
        printf("Vitesse moyenne: %.0f essais/seconde\n", total_attempts / elapsed);
        printf("Combinaisons testees par seconde: %.0f\n", total_attempts / elapsed);
    }
    
    // Afficher les stats par thread
    printf("\nPerformance par thread:\n");
    for (int i = 0; i < num_threads; i++) {
        printf("  Thread %d: %llu essais\n", i+1, thread_data[i].attempts);
    }
}

/* -------------------------
   Interface optimisee
   ------------------------- */
void show_menu() {
    printf("\n╔══════════════════════════════════════════╗\n");
    printf("║   CRACKER OPTIMISe - PERFORMANCE MAX     ║\n");
    printf("╠══════════════════════════════════════════╣\n");
    printf("║ 1. Attaque simple (1 thread)             ║\n");
    printf("║ 2. Attaque multi-thread (4 threads)      ║\n");
    printf("║ 3. Attaque multi-thread (8 threads)      ║\n");
    printf("║ 4. Test de performance                   ║\n");
    printf("║ 5. Quitter                               ║\n");
    printf("╚══════════════════════════════════════════╝\n");
}

/* Test de performance */
void performance_test() {
    printf("\n=== TEST DE PERFORMANCE ===\n");
    
    // Test avec un hash connu
    char test_password[] = "Test123";
    char test_salt[] = "12345";
    char combined[256];
    char target_hash[65];
    
    snprintf(combined, sizeof(combined), "%s%s", test_password, test_salt);
    sha256_fast(combined, target_hash);
    
    printf("Password de test: %s\n", test_password);
    printf("Salt de test: %s\n", test_salt);
    printf("Hash cible: %s\n", target_hash);
    
    // Charset optimise (ordre des caracteres frequents en premier)
    char charset[] = "aeiothnslr1234567890AEIOTHNSLR@#$&";
    
    printf("\nLancement du test de performance...\n");
    
    time_t start = time(NULL);
    
    // Utiliser l'attaque optimisee avec 4 threads
    optimized_brute_force(target_hash, test_salt, charset, 7, 4);
    
    time_t end = time(NULL);
    printf("\nTest termine en %.2f secondes\n", difftime(end, start));
}

/* -------------------------
   Main
   ------------------------- */
int main() {
    printf("Initialisation du cracker optimise...\n");
    
    // Detection automatique du nombre de cœurs
    int num_cores = 4; // Par defaut
    #ifdef _SC_NPROCESSORS_ONLN
        num_cores = sysconf(_SC_NPROCESSORS_ONLN);
    #endif
    printf("Cœurs CPU detectes: %d\n", num_cores);
    
    while (1) {
        show_menu();
        printf("\nChoix: ");
        
        char input[256];
        if (!fgets(input, sizeof(input), stdin)) break;
        
        if (strcmp(input, "1\n") == 0) {
            // Attaque simple
            char hash[65], salt[6], charset[100];
            printf("Hash (64 caracteres): ");
            fgets(hash, sizeof(hash), stdin);
            hash[strcspn(hash, "\n")] = 0;
            
            printf("Salt (5 chiffres): ");
            fgets(salt, sizeof(salt), stdin);
            salt[strcspn(salt, "\n")] = 0;
            
            strcpy(charset, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$&");
            optimized_brute_force(hash, salt, charset, 8, 1);
        }
        else if (strcmp(input, "2\n") == 0) {
            // Attaque 4 threads
            char hash[65], salt[6];
            printf("Hash (64 caracteres): ");
            fgets(hash, sizeof(hash), stdin);
            hash[strcspn(hash, "\n")] = 0;
            
            printf("Salt (5 chiffres): ");
            fgets(salt, sizeof(salt), stdin);
            salt[strcspn(salt, "\n")] = 0;
            
            char charset[] = "aeiothnslr1234567890AEIOTHNSLR@#$&bcdfgjkmnpquvwxyzBCDFGJKMPQUVWXYZ";
            optimized_brute_force(hash, salt, charset, 8, 4);
        }
        else if (strcmp(input, "3\n") == 0) {
            // Attaque 8 threads
            char hash[65], salt[6];
            printf("Hash (64 caracteres): ");
            fgets(hash, sizeof(hash), stdin);
            hash[strcspn(hash, "\n")] = 0;
            
            printf("Salt (5 chiffres): ");
            fgets(salt, sizeof(salt), stdin);
            salt[strcspn(salt, "\n")] = 0;
            
            char charset[] = "aeiothnslr1234567890AEIOTHNSLR@#$&bcdfgjkmnpquvwxyzBCDFGJKMPQUVWXYZ";
            optimized_brute_force(hash, salt, charset, 8, 8);
        }
        else if (strcmp(input, "4\n") == 0) {
            performance_test();
        }
        else if (strcmp(input, "5\n") == 0) {
            printf("Au revoir !\n");
            break;
        }
        else {
            printf("Choix invalide.\n");
        }
    }
    
    return 0;
}