#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
    #define CLEAR "cls"
#else
    #define CLEAR "clear"
#endif

#define NAME_LEN 64
#define SIG_LEN  48

typedef struct File {
    char name[NAME_LEN];
    int size;
    struct File *next;
} File;

typedef struct Sig {
    char pattern[SIG_LEN];
    struct Sig *next;
} Sig;

static File *cleanList = NULL, *suspectList = NULL, *quarantineList = NULL;
static Sig  *sigList = NULL;

// Helpers
static File *create_file(const char *name, int size) {
    File *f = malloc(sizeof(File));
    strcpy(f->name, name);
    f->size = size;
    f->next = NULL;
    return f;
}

static Sig *create_sig(const char *pattern) {
    Sig *s = malloc(sizeof(Sig));
    strcpy(s->pattern, pattern);
    s->next = NULL;
    return s;
}

static void insert_file(File **head, File *node) {
    node->next = *head;
    *head = node;
}

static File *remove_file(File **head, const char *name) {
    File *cur = *head, *prev = NULL;
    while (cur) {
        if (!strcmp(cur->name, name)) {
            if (prev) prev->next = cur->next;
            else *head = cur->next;
            cur->next = NULL;
            return cur;
        }
        prev = cur;
        cur = cur->next;
    }
    return NULL;
}

static int file_exists(const char *name) {
    for (File *t = cleanList; t; t = t->next) if (!strcmp(t->name, name)) return 1;
    for (File *t = suspectList; t; t = t->next) if (!strcmp(t->name, name)) return 1;
    for (File *t = quarantineList; t; t = t->next) if (!strcmp(t->name, name)) return 1;
    return 0;
}

//   Commands
static void add_sig(void) {
    char pattern[SIG_LEN];
    printf("Enter signature: ");
    if (scanf("%47s", pattern) != 1) return;
    for (Sig *s = sigList; s; s = s->next)
        if (!strcmp(s->pattern, pattern)) { printf("Already exists.\n"); return; }
    Sig *node = create_sig(pattern);
    node->next = sigList;
    sigList = node;
    printf("Added '%s'.\n", pattern);
}

static void del_sig(void) {
    char pattern[SIG_LEN];
    printf("Enter signature to delete: ");
    if (scanf("%47s", pattern) != 1) return;
    Sig *cur = sigList, *prev = NULL;
    while (cur) {
        if (!strcmp(cur->pattern, pattern)) {
            if (prev) prev->next = cur->next;
            else sigList = cur->next;
            free(cur);
            printf("Deleted '%s'.\n", pattern);
            return;
        }
        prev = cur; cur = cur->next;
    }
    printf("Not found.\n");
}

static void load_file(void) {
    char name[NAME_LEN]; int size;
    printf("Enter file name: ");
    if (scanf("%63s", name) != 1) return;
    printf("Enter file size (KB): ");
    if (scanf("%d", &size) != 1) return;
    if (file_exists(name)) { printf("File exists.\n"); return; }
    insert_file(&cleanList, create_file(name, size));
    printf("Loaded '%s' (%d KB).\n", name, size);
}

static int match_sig(const char *filename) {
    for (Sig *s = sigList; s; s = s->next)
        if (strstr(filename, s->pattern)) return 1;
    return 0;
}

static void scan(void) {
    if (!sigList) { printf("No signatures.\n"); return; }
    File *cur = cleanList, *prev = NULL; int moved = 0;
    while (cur) {
        File *next = cur->next;
        if (match_sig(cur->name)) {
            if (prev) prev->next = cur->next; else cleanList = cur->next;
            insert_file(&suspectList, cur);
            moved++;
        } else prev = cur;
        cur = next;
    }
    printf("Scan complete. %d file(s) moved.\n", moved);
}

static void quarantine(void) {
    char name[NAME_LEN];
    printf("Enter file to quarantine: ");
    if (scanf("%63s", name) != 1) return;
    File *node = remove_file(&suspectList, name);
    if (!node) printf("Not found.\n");
    else { insert_file(&quarantineList, node); printf("Quarantined '%s'.\n", name); }
}

static void restore(void) {
    char name[NAME_LEN];
    printf("Enter file to restore: ");
    if (scanf("%63s", name) != 1) return;
    File *node = remove_file(&quarantineList, name);
    if (!node) printf("Not found.\n");
    else { insert_file(&cleanList, node); printf("Restored '%s'.\n", name); }
}

static void show_list(File *head, const char *title) {
    printf("\n--- %s ---\n", title);
    if (!head) { printf("Empty.\n"); return; }
    for (File *f = head; f; f = f->next)
        printf("Name: %-20s | %d KB\n", f->name, f->size);
}

static void report(void) {
    show_list(cleanList, "CLEAN");
    show_list(suspectList, "SUSPECT");
    show_list(quarantineList, "QUARANTINE");
    printf("\n--- SIGNATURES ---\n");
    if (!sigList) printf("None.\n");
    else for (Sig *s = sigList; s; s = s->next) printf("- %s\n", s->pattern);
}

static void purge(void) {
    File *f; Sig *s;
    while ((f = cleanList)) { cleanList = f->next; free(f); }
    while ((f = suspectList)) { suspectList = f->next; free(f); }
    while ((f = quarantineList)) { quarantineList = f->next; free(f); }
    while ((s = sigList)) { sigList = s->next; free(s); }
    printf("All lists cleared.\n");
}

//  Menu
static void menu(void) {
    printf("\n==== Antivirus Menu ====\n");
    printf("1 Add signature\n2 Delete signature\n3 Load file\n4 Scan\n");
    printf("5 Quarantine\n6 Restore\n7 Report\n8 Purge\n9 Exit\n");
    printf("Choice: ");
}

int main(void) {
    int choice;
    while (1) {
        menu();
        if (scanf("%d", &choice) != 1) { getchar(); continue; }
        system(CLEAR);
        switch (choice) {
            case 1: add_sig(); break;
            case 2: del_sig(); break;
            case 3: load_file(); break;
            case 4: scan(); break;
            case 5: quarantine(); break;
            case 6: restore(); break;
            case 7: report(); break;
            case 8: purge(); break;
            case 9: purge(); printf("Goodbye.\n"); return 0;
            default: printf("Invalid choice.\n");
        }
    }
}
