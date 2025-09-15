# All in

Tags : FastBin Dup, Chunk Overlap, Tcache Poisoning, Format String

## Recon

Given a binary name **All in, libc.so** and a linker.

<figure><img src="../../.gitbook/assets/image.png" alt=""><figcaption></figcaption></figure>

The protection is full here. From RELRO until PIE so we have limited way to spawning a shell here. Let's investigate the binary direclty. Here below the reconstucted code by our fellow LLM.

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#define MAX_SEATS 10
#define MIN_BET 10
#define MAX_NOTE_SIZE 0x78  

char *notes[MAX_SEATS] = {0};
void setup(void);
void show_menu(void);
void cmd_add(void);
void cmd_view(void);
void cmd_delete(void); 

int main(void)
{
    int choice = -1;
    setup();

    puts("Welcome to the King's Hold'em Lounge.");
    puts("Wait are you guys all friends?");
    puts("Whatever we get comission anyways let's start.");

    while (choice != 4) {
        show_menu();
        if (scanf("%d%*c", &choice) != 1) {
            puts("Invalid input.");
            int c;
            while ((c = getchar()) != '\n' && c != EOF) {}
            choice = -1;
            continue;
        }

        switch (choice) {
            case 1:
                cmd_add();
                break;
            case 2:
                cmd_view();
                break;
            case 3:
                cmd_delete();
                break;
            case 4:
                puts("See you next time.");
                break;
            default:
                puts("We don't do that here.");
                break;
        }
    }
    return 0;
}

void show_menu(void)
{
    puts("=== King's Hold'em Lounge ===");
    puts("[1] Raise");
    puts("[2] Peek");
    puts("[3] Fold");
    puts("[4] Bail out");
    printf(">> ");
}

void cmd_delete(void)
{
    int seat = 0;
    puts("Seat number: ");
    if (scanf("%d%*c", &seat) != 1) {
        puts("Invalid input.");
        return;
    }

    seat -= 1; 
    if ((unsigned)seat < MAX_SEATS) {
        if (notes[seat]) {
            free(notes[seat]);
        }
        printf("Player %d folded.\n", seat + 1);
    } else {
        puts("No such seat.");
    }
}

void cmd_view(void)
{
    int seat = 0;
    puts("Seat number: ");
    if (scanf("%d%*c", &seat) != 1) {
        puts("Invalid input.");
        return;
    }

    seat -= 1;
    if ((unsigned)seat < MAX_SEATS) {
        printf("Player %d took a look at their note:\n", seat + 1);
        if (notes[seat]) {
            printf(notes[seat], seat + 1, (long long)8 * seat, 0LL);
        } else {
            puts("There's nothing there");
        }
    } else {
        puts("No such seat.");
    }
}

void cmd_add(void)
{
    int seat = 0;
    size_t amount = 0;
    char smallbuf[120]; 
    void *heapbuf = NULL;

    printf("Seat number: ");
    if (scanf("%d%*c", &seat) != 1) {
        puts("Invalid input.");
        return;
    }

    seat -= 1;
    if ((unsigned)seat >= MAX_SEATS) {
        puts("No such seat.");
        return;
    }

    printf("Raise amount: ");
    if (scanf("%zu%*c", &amount) != 1) {
        puts("Invalid input.");
        return;
    }

    if (amount <= (size_t)MIN_BET) {
        puts("This isn't a home game, minimum $10.");
        return;
    }

    if (amount > MAX_NOTE_SIZE) {
        puts("Relax, that's too much.");
        return;
    }

    printf("Add a note for this bet: ");
    if (amount >= sizeof(smallbuf))
        amount = sizeof(smallbuf) - 1;

    if (!fgets(smallbuf, (int)amount, stdin)) {
        puts("Failed to read note.");
        return;
    }

 
    if (strchr(smallbuf, '$')) {
        puts("Sorry, we don't do tips here.");
        return;
    }

    heapbuf = malloc(amount);
    if (!heapbuf) {
        puts("Allocation failed.");
        return;
    }
    memcpy(heapbuf, smallbuf, amount);
    notes[seat] = heapbuf;

    printf("Player %d raised $%zu.\n", seat + 1, amount);
}


```

We have some vulnerablity here which

1. Format String Vulnerabilities\
   `printf(notes[seat], seat + 1, (long long)8 * seat, 0LL);` at `cmd_view` function.
2. UAF\
   Clearly at cmd\_delete is not nullify the saved pointer in the list.

So, We can exploit the format string to leak **hopefully** stack addresses, PIE Base address, Libc base address or even Heap.

\
&#x20;  &#x20;
--------------
