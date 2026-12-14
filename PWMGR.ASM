; D4 Password Manager | Computer Organization and Assembly Language
; Abdul Hannan 70186845, Amina Nadeem 70189680, Danish Naeem 70186866
; Build: nasm -f bin -o PWMGR.COM PWMGR.ASM
bits 16
cpu 8086
org 100h

struc PasswordEntry
    .website:  resb 30
    .username: resb 20
    .password: resb 20
    .category: resb 15
    .notes:    resb 50
endstruc

MAX_ENTRIES equ 20
MASTER_CAP  equ 33
PASS_LEN    equ 16
LOCK_TICKS  equ 2185                 ; about 120 seconds at 18.2 BIOS ticks/s
DAY_HIGH    equ 0018h
DAY_LOW     equ 00B0h                 ; BIOS tick counter resets at 001800B0h
HEADER_SIZE equ 8
MAX_FILE    equ HEADER_SIZE + 2 + MAX_ENTRIES * PasswordEntry_size + 2

jmp start

vaultFile  db 'VAULT.DAT',0
vaultTemp  db 'VAULT.TMP',0
vaultBak   db 'VAULT.BAK',0
exportFile db 'PMEXPORT.DAT',0
exportTemp db 'PMEXPORT.TMP',0
exportBak  db 'PMEXPORT.BAK',0

title        db 'D4 | PASSWORD MANAGER | 8086',13,10,0
menuText     db 13,10,' 1  Set master password (first run)',13,10
             db ' 2  Add entry',13,10,' 3  Generate strong password',13,10
             db ' 4  View all entries (passwords hidden)',13,10
             db ' 5  Show password for one entry',13,10,' 6  Search',13,10
             db ' 7  Edit entry',13,10,' 8  Delete entry',13,10
             db ' 9  Save encrypted vault',13,10,'10  Load encrypted vault',13,10
             db '11  Clear all',13,10,'12  Export encrypted copy',13,10
             db '13  Import encrypted copy',13,10,' 0  Exit',13,10,'Choice: ',0
setupMsg     db 'No saved vault. Set a master password to begin.',13,10,0
newKeyMsg    db 'Master password (8-32 characters): ',0
repeatKeyMsg db 'Repeat master password: ',0
loginMsg     db 'Enter master password to unlock: ',0
keyShortMsg  db 'Use at least 8 characters for the master password.',13,10,0
keyMatchMsg  db 'The two master passwords differ. Try again.',13,10,0
badKeyMsg    db 'Incorrect master password.',13,10,0
keySetMsg    db 'Master password set. Empty encrypted vault saved.',13,10,0
keyExistsMsg db 'The master password is already set for this vault.',13,10,0
lockMsg      db 'Session locked after inactivity.',13,10,0
unlockMsg    db 'Session unlocked.',13,10,0
fullMsg      db 'Vault is full (20 entries).',13,10,0
websiteMsg   db 'Website (1-29): ',0
usernameMsg  db 'Username (1-19): ',0
categoryMsg  db 'Category (1-14): ',0
notesMsg     db 'Notes (optional, up to 49): ',0
editMsg      db 'Enter replacement fields. A blank Notes field clears the notes.',13,10,0
passwordMode db 'Password mode [M]anual / [G]enerate: ',0
passwordMsg  db 'Password (1-19): ',0
emptyMsg     db 'This field is required.',13,10,0
duplicateMsg db 'Duplicate website and username combination.',13,10,0
addedMsg     db 'Entry added. Save to keep your changes.',13,10,0
editedMsg    db 'Entry updated. Save to keep your changes.',13,10,0
removedMsg   db 'Entry deleted. Save to keep your changes.',13,10,0
clearedMsg   db 'All entries cleared. Save to keep your changes.',13,10,0
noEntriesMsg db 'The vault has no entries.',13,10,0
badChoiceMsg db 'Invalid choice.',13,10,0
badIDMsg     db 'Invalid entry number.',13,10,0
idMsg        db 'Entry number: ',0
verifyMsg    db 'Confirm master password: ',0
revealMsg    db 'Password: ',0
generatedMsg db 'Generated password: ',0
autoMsg      db 'Generated a password and stored it in the entry.',13,10,0
strengthMsg  db 'Strength: ',0
weakMsg      db 'Weak',13,10,0
fairMsg      db 'Fair',13,10,0
strongMsg    db 'Strong',13,10,0
pauseMsg     db 'Press Enter to hide and return: ',0
searchMode   db 'Search by [W]ebsite or [C]ategory: ',0
searchMsg    db 'Search text: ',0
noMatchMsg   db 'No matching entries.',13,10,0
websiteLabel db '  Website : ',0
userLabel    db '  Username: ',0
categoryLabel db '  Category: ',0
notesLabel   db '  Notes   : ',0
hiddenLabel  db '  Password: [hidden]',13,10,0
entryLabel   db 13,10,'Entry #',0
blankLine    db 13,10,0
yesText      db '[y/N]: ',0
cancelMsg    db 'Cancelled.',13,10,0
deleteMsg    db 'Delete this entry? ',0
clearMsg     db 'Clear all entries? ',0
loadConfirm  db 'Discard unsaved changes and load? ',0
importMsg    db 'Replace current entries with PMEXPORT.DAT? ',0
exitConfirm  db 'Exit and discard unsaved changes? ',0
savedMsg     db 'Encrypted vault saved to VAULT.DAT.',13,10,0
loadedMsg    db 'Encrypted vault loaded.',13,10,0
exportedMsg  db 'Encrypted copy written to PMEXPORT.DAT.',13,10,0
importedMsg  db 'Encrypted copy imported. Save to update VAULT.DAT.',13,10,0
missingMsg   db 'Encrypted file was not found.',13,10,0
corruptMsg   db 'Invalid or damaged encrypted file.',13,10,0
fileErrorMsg db 'DOS file operation failed. Check write access and file availability.',13,10,0
backupMsg    db 'Using the backup copy of the encrypted file.',13,10,0

upperSet db 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
lowerSet db 'abcdefghijklmnopqrstuvwxyz'
digitSet db '0123456789'
symbolSet db '!@#$%&*+-_=?'
classes dw upperSet, lowerSet, digitSet, symbolSet
classSizes db 26,26,10,12

; Menu procedures return to the common dispatch loop.
menuActions dw exitProgram, masterAlreadySet, addEntry, generateMenu, viewAll
            dw showPassword, searchEntries, editEntry, deleteEntry, saveVault
            dw loadVault, clearAll, exportVault, importVault

stackTop dw 0
entryCount dw 0
selected dw 0                        ; 1-based row number
skipDuplicate dw 0                   ; 0 on Add, selected row on Edit
masterLength dw 0
lineLength dw 0
fileSize dw 0
bytesWritten dw 0
pathMain dw 0
pathTemp dw 0
pathBak dw 0
prngState dw 0
lastLow dw 0
lastHigh dw 0
dirty db 0
unlocked db 0
redirected db 0
inputByte db 0
found db 0
searchOffset dw 0
masterKey times MASTER_CAP db 0
lineBuffer times 50 db 0
secretBuffer times MASTER_CAP db 0
generated times PASS_LEN+1 db 0
draft times PasswordEntry_size db 0
entries times MAX_ENTRIES * PasswordEntry_size db 0
fileBuffer times MAX_FILE+1 db 0     ; the extra byte detects oversized files

start:
    cld
    push cs
    pop ds
    push cs
    pop es
    mov [stackTop],sp
    call installHandlers
    call setupInput
    call clearScreen
    mov dx,title
    call print
    call setVaultPaths
    call readVaultFile
    cmp al,1
    je firstRun
    or al,al
    jz startupLogin
    call fileStatus
    mov ax,4C01h
    int 21h

firstRun:
    mov dx,setupMsg
    call print
    call setMaster
    jmp beginSession

startupLogin:
    mov dx,loginMsg
    call readSecret
    mov si,secretBuffer
    mov cx,[lineLength]
    or cx,cx
    jz .badKey
    call keyVerifier
    cmp ax,[fileBuffer+6]
    jne .badKey
    call useSecretAsMaster
    call decodeVault
    or al,al
    jnz .decodeFailed
    call installVault
    mov dx,unlockMsg
    call print
    jmp beginSession
.badKey:
    call clearSecret
    mov dx,badKeyMsg
    call print
    jmp startupLogin
.decodeFailed:
    call fileStatus
    mov ax,4C01h
    int 21h

beginSession:
    call markActivity
    mov byte [unlocked],1
menu:
    call clearTransient
    mov di,fileBuffer
    mov cx,MAX_FILE+1
    call zeroBytes
    mov dx,menuText
    call print
    call readNumber
    jc .invalid
    cmp ax,13
    ja .invalid
    mov bx,ax
    shl bx,1
    call [menuActions+bx]
    jmp menu
.invalid:
    mov dx,badChoiceMsg
    call print
    jmp menu

setMaster:
    mov dx,newKeyMsg
    call readSecret
    cmp word [lineLength],8
    jb .short
    mov si,secretBuffer
    call onlySpaces
    jz .short
    call useSecretAsMaster
    mov dx,repeatKeyMsg
    call readSecret
    call secretMatches
    jc .mismatch
    call writeVaultFile
    or al,al
    jnz .writeError
    mov dx,keySetMsg
    jmp print
.short:
    mov dx,keyShortMsg
    call print
    jmp setMaster
.mismatch:
    mov dx,keyMatchMsg
    call print
    jmp setMaster
.writeError:
    call fileStatus
    mov ax,4C01h
    int 21h

masterAlreadySet:
    mov dx,keyExistsMsg
    jmp print

; Idle timeout can occur inside any interactive prompt. Keep the in-memory
; vault, discard unfinished input, and unwind to the top-level menu stack.
autoLock:
    mov sp,[stackTop]
    mov byte [unlocked],0
    call clearTransient
    call clearScreen
    mov dx,lockMsg
    call print
.retry:
    mov dx,loginMsg
    call readSecret
    call secretMatches
    jc .retry
    mov dx,unlockMsg
    call print
    jmp beginSession

addEntry:
    cmp word [entryCount],MAX_ENTRIES
    jae .full
    mov word [skipDuplicate],0
    call readDraft
    jc .done
    mov ax,[entryCount]
    inc ax
    call rowAddress
    call commitDraft
    inc word [entryCount]
    mov dx,addedMsg
    jmp print
.full:
    mov dx,fullMsg
    call print
.done:
    ret

editEntry:
    call chooseEntry
    jc .done
    mov ax,[selected]
    mov [skipDuplicate],ax
    mov dx,editMsg
    call print
    call readDraft
    jc .done
    mov ax,[selected]
    call rowAddress
    call commitDraft
    mov dx,editedMsg
    call print
.done:
    ret

readDraft:
    mov di,draft+PasswordEntry.website
    mov dx,websiteMsg
    mov cx,29
    call requiredField
    mov di,draft+PasswordEntry.username
    mov dx,usernameMsg
    mov cx,19
    call requiredField
    call isDuplicate
    jnc .unique
    mov dx,duplicateMsg
    call print
    stc
    ret
.unique:
    mov di,draft+PasswordEntry.category
    mov dx,categoryMsg
    mov cx,14
    call requiredField
    mov di,draft+PasswordEntry.notes
    mov dx,notesMsg
    mov cx,49
    xor bx,bx
    call promptLine
.mode:
    mov dx,passwordMode
    call readChoice
    cmp al,'g'
    je .generate
    cmp al,'m'
    jne .badMode
.manual:
    mov dx,passwordMsg
    call print
    mov di,draft+PasswordEntry.password
    mov cx,19
    mov bl,1
    call readLine
    mov si,draft+PasswordEntry.password
    call onlySpaces
    jnz .strength
    mov dx,emptyMsg
    call print
    jmp .manual
.generate:
    call generatePassword
    mov si,generated
    mov di,draft+PasswordEntry.password
    mov cx,PASS_LEN+1
    rep movsb
    mov dx,autoMsg
    call print
.strength:
    mov si,draft+PasswordEntry.password
    call showStrength
    clc
    ret
.badMode:
    mov dx,badChoiceMsg
    call print
    jmp .mode

; Input: DX prompt, DS:DI field, CX maximum characters. Preserve all three.
requiredField:
    xor bx,bx
.retry:
    call promptLine
    mov si,di
    call onlySpaces
    jnz .done
    push dx
    mov dx,emptyMsg
    call print
    pop dx
    jmp .retry
.done:
    ret

; CF=1 for equal website AND username (ASCII case insensitive).
isDuplicate:
    mov bx,1
    mov di,entries
.next:
    cmp bx,[entryCount]
    ja .no
    cmp bx,[skipDuplicate]
    je .advance
    mov si,draft+PasswordEntry.website
    call equalFolded
    jne .advance
    push di
    add di,PasswordEntry.username
    mov si,draft+PasswordEntry.username
    call equalFolded
    pop di
    je .yes
.advance:
    inc bx
    add di,PasswordEntry_size
    jmp .next
.no:
    clc
    ret
.yes:
    stc
    ret

commitDraft:
    mov si,draft
    mov cx,PasswordEntry_size
    rep movsb
    mov byte [dirty],1
    ret

viewAll:
    call haveEntries
    jc .done
    mov bx,1
    mov di,entries
.next:
    call printEntry
    inc bx
    add di,PasswordEntry_size
    cmp bx,[entryCount]
    jbe .next
.done:
    ret

showPassword:
    call chooseEntry
    jc .done
    call confirmMaster
    jc .done
    mov dx,revealMsg
    call print
    mov ax,[selected]
    call rowAddress
    lea dx,[di+PasswordEntry.password]
    call print
    call newline
    call hideAfterEnter
.done:
    ret

searchEntries:
    call haveEntries
    jc .done
    mov dx,searchMode
    call readChoice
    mov word [searchOffset],PasswordEntry.website
    cmp al,'w'
    je .query
    cmp al,'c'
    jne .invalid
    mov word [searchOffset],PasswordEntry.category
.query:
    mov di,lineBuffer
    mov dx,searchMsg
    mov cx,29
    call requiredField
    mov byte [found],0
    mov bx,1
    mov di,entries
.next:
    mov si,di
    add si,[searchOffset]
    call containsFolded
    jc .advance
    mov byte [found],1
    call printEntry
.advance:
    inc bx
    add di,PasswordEntry_size
    cmp bx,[entryCount]
    jbe .next
    cmp byte [found],0
    jne .done
    mov dx,noMatchMsg
    jmp print
.invalid:
    mov dx,badChoiceMsg
    jmp print
.done:
    ret

deleteEntry:
    call chooseEntry
    jc .done
    mov dx,deleteMsg
    call confirm
    jc .done
    mov ax,[entryCount]
    sub ax,[selected]
    mov cx,PasswordEntry_size
    mul cx
    mov cx,ax
    mov ax,[selected]
    call rowAddress
    lea si,[di+PasswordEntry_size]
    rep movsb                       ; move later records one slot left
    mov cx,PasswordEntry_size
    call zeroBytes                  ; scrub the vacated final slot
    dec word [entryCount]
    mov byte [dirty],1
    mov dx,removedMsg
    call print
.done:
    ret

clearAll:
    call haveEntries
    jc .done
    mov dx,clearMsg
    call confirm
    jc .done
    call confirmMaster
    jc .done
    mov di,entries
    mov cx,MAX_ENTRIES*PasswordEntry_size
    call zeroBytes
    mov word [entryCount],0
    mov byte [dirty],1
    mov dx,clearedMsg
    call print
.done:
    ret

exitProgram:
    cmp byte [dirty],0
    je .exit
    mov dx,exitConfirm
    call confirm
    jc .done
.exit:
    mov di,masterKey
    mov cx,fileBuffer+MAX_FILE+1-masterKey
    call zeroBytes
    mov ax,4C00h
    int 21h
.done:
    ret

haveEntries:
    cmp word [entryCount],0
    jne .yes
    mov dx,noEntriesMsg
    call print
    stc
    ret
.yes:
    clc
    ret

chooseEntry:
    call haveEntries
    jc .done
    mov dx,idMsg
    call print
    call readNumber
    jc .invalid
    or ax,ax
    jz .invalid
    cmp ax,[entryCount]
    ja .invalid
    mov [selected],ax
    clc
.done:
    ret
.invalid:
    mov dx,badIDMsg
    call print
    stc
    ret

; AX=1-based row -> DI=address. Preserves CX and DX.
rowAddress:
    push dx
    dec ax
    mov di,PasswordEntry_size
    mul di
    mov di,entries
    add di,ax
    pop dx
    ret

; DI=row address, BX=1-based row. Password bytes are never read by this routine.
printEntry:
    mov dx,entryLabel
    call print
    mov ax,bx
    call printNumber
    call newline
    mov dx,websiteLabel
    call print
    lea dx,[di+PasswordEntry.website]
    call print
    call newline
    mov dx,userLabel
    call print
    lea dx,[di+PasswordEntry.username]
    call print
    call newline
    mov dx,categoryLabel
    call print
    lea dx,[di+PasswordEntry.category]
    call print
    call newline
    mov dx,notesLabel
    call print
    lea dx,[di+PasswordEntry.notes]
    call print
    call newline
    mov dx,hiddenLabel
    jmp print

; DS:SI and DS:DI -> ZF=1 when equal after ASCII case folding.
equalFolded:
    push si
    push di
    push ax
    push dx
.next:
    mov al,[si]
    call lowerAscii
    mov dl,al
    mov al,[di]
    call lowerAscii
    cmp dl,al
    jne .done
    inc si
    inc di
    or al,al
    jnz .next
.done:
    pop dx
    pop ax
    pop di
    pop si
    ret

; DS:SI haystack, lineBuffer query -> CF=0 when it contains the query.
containsFolded:
    push di
    push dx
    push bp
    mov bp,si
.atStart:
    mov di,lineBuffer
    mov si,bp
.next:
    mov al,[di]
    or al,al
    jz .yes
    call lowerAscii
    mov dl,al
    mov al,[si]
    call lowerAscii
    cmp dl,al
    jne .advance
    inc di
    inc si
    jmp .next
.advance:
    cmp byte [ds:bp],0
    je .no
    inc bp
    jmp .atStart
.yes:
    clc
    jmp .done
.no:
    stc
.done:
    pop bp
    pop dx
    pop di
    ret

lowerAscii:
    cmp al,'A'
    jb .done
    cmp al,'Z'
    ja .done
    add al,'a'-'A'
.done:
    ret

; ---------- Console I/O and session clock ----------

longInputMsg db 'Input too long. Re-enter: ',0
skipLF db 0

; Safe exit: DOS calls INT 23h on Ctrl-C/Ctrl-Break and INT 24h on a critical
; disk error. The default handlers terminate the program at once, skipping the
; unsaved-changes prompt and the memory scrub. DOS restores both vectors from
; the PSP when the program ends, so no cleanup is needed.
installHandlers:
    mov dx,breakHandler
    mov ax,2523h                    ; set INT 23h vector to DS:DX
    int 21h
    mov dx,criticalHandler
    mov ax,2524h                    ; set INT 24h vector to DS:DX
    int 21h
    ret

breakHandler:
    iret                            ; ignore Ctrl-C; menu option 0 exits safely

criticalHandler:
    mov al,3                        ; Fail: DOS returns CF=1 to the file routine
    iret

setupInput:
    mov ax,4400h                   ; IOCTL device information for STDIN
    xor bx,bx
    int 21h
    jc .done
    test dl,80h
    jnz .done
    mov byte [redirected],1
.done:
    ret

clearScreen:
    cmp byte [redirected],0
    jne .done
    mov ax,0003h                    ; BIOS 80x25 text mode, clears the screen
    int 10h
.done:
    ret

newline:
    mov dx,blankLine
    jmp print

; Print NUL-terminated DS:DX via DOS handle 1. '$' is ordinary text.
print:
    push ax
    push bx
    push cx
    push dx
    push si
    mov si,dx
    xor cx,cx
.count:
    lodsb
    or al,al
    jz .write
    inc cx
    jmp .count
.write:
    jcxz .done
    mov bx,1
    mov ah,40h
    int 21h
.done:
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret

putChar:
    push ax
    push dx
    mov dl,al
    mov ah,02h
    int 21h
    pop dx
    pop ax
    ret

printNumber:
    push ax
    push bx
    push cx
    push dx
    mov bx,10
    xor cx,cx
.divide:
    xor dx,dx
    div bx
    push dx
    inc cx
    or ax,ax
    jnz .divide
.emit:
    pop ax
    add al,'0'
    call putChar
    loop .emit
    pop dx
    pop cx
    pop bx
    pop ax
    ret

promptLine:
    call print
    jmp readLine

readSecret:
    mov di,secretBuffer
    mov cx,MASTER_CAP-1
    mov bl,1
    jmp promptLine

readChoice:
    mov di,lineBuffer
    mov cx,1
    xor bx,bx
    call promptLine
    mov al,[lineBuffer]
    jmp lowerAscii

readNumber:
    mov di,lineBuffer
    mov cx,3
    xor bx,bx
    call readLine
    mov cx,[lineLength]
    jcxz .invalid
    mov si,lineBuffer
    xor ax,ax
    mov bx,10
.next:
    mul bx
    mov dl,[si]
    sub dl,'0'
    cmp dl,9
    ja .invalid
    xor dh,dh
    add ax,dx
    inc si
    loop .next
    clc
    ret
.invalid:
    stc
    ret

; DI=destination, CX=capacity excluding NUL, BL=1 to mask. Preserves registers.
; Overlong lines are rejected. Backspace works before and after reaching capacity.
readLine:
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push bp
    mov si,di
.reset:
    push cx
    inc cx
    call zeroBytes
    pop cx
    mov di,si
    xor bp,bp                       ; number of characters beyond capacity
.next:
    call nextChar
    cmp al,13
    je .finish
    cmp al,8
    je .backspace
    cmp al,32
    jb .next
    cmp al,126
    ja .next
    mov dx,di
    sub dx,si
    cmp dx,cx
    jae .overflow
    stosb
    test bl,1
    jz .echo
    mov al,'*'
.echo:
    call putChar
    jmp .next
.overflow:
    cmp bp,0FFFFh
    je .next
    inc bp
    jmp .next
.backspace:
    or bp,bp
    jz .erase
    dec bp
    jmp .next
.erase:
    cmp di,si
    je .next
    dec di
    mov byte [di],0
    mov al,8
    call putChar
    mov al,' '
    call putChar
    mov al,8
    call putChar
    jmp .next
.finish:
    call newline
    or bp,bp
    jz .done
    mov dx,longInputMsg
    call print
    jmp .reset
.done:
    mov byte [di],0
    sub di,si
    mov [lineLength],di
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret

nextChar:
    push bx
    push cx
    push dx
    cmp byte [redirected],0
    jne .redirected
.poll:
    call checkIdle
    mov ah,06h
    mov dl,0FFh
    int 21h
    jnz .key
    int 28h                        ; tell DOS the program is idle
    jmp .poll
.key:
    call markActivity
    or al,al
    jnz .return
    mov ah,06h                      ; consume an extended key's scan code
    int 21h
    jmp .poll
.redirected:
    xor bx,bx
    mov cx,1
    mov dx,inputByte
    mov ah,3Fh
    int 21h
    jc .endInput
    or ax,ax
    jz .endInput
    mov al,[inputByte]
    cmp al,10
    je .lf
    mov byte [skipLF],0
    cmp al,13
    jne .return
    mov byte [skipLF],1
    jmp .return
.lf:
    cmp byte [skipLF],0
    je .convertLF
    mov byte [skipLF],0
    jmp .redirected
.convertLF:
    mov al,13
.return:
    pop dx
    pop cx
    pop bx
    ret
.endInput:
    mov di,masterKey
    mov cx,fileBuffer+MAX_FILE+1-masterKey
    call zeroBytes
    mov ax,4C01h
    int 21h

markActivity:
    push ax
    push cx
    push dx
    xor ah,ah
    int 1Ah
    mov [lastLow],dx
    mov [lastHigh],cx
    pop dx
    pop cx
    pop ax
    ret

checkIdle:
    cmp byte [unlocked],0
    je .done
    xor ah,ah
    int 1Ah
    sub dx,[lastLow]
    sbb cx,[lastHigh]
    jnc .elapsed
    add dx,DAY_LOW                  ; account for the BIOS midnight reset
    adc cx,DAY_HIGH
.elapsed:
    or cx,cx
    jnz .lock
    cmp dx,LOCK_TICKS
    jb .done
.lock:
    jmp autoLock
.done:
    ret

confirm:
    call print
    mov dx,yesText
    call readChoice
    cmp al,'y'
    je .yes
    mov dx,cancelMsg
    call print
    stc
    ret
.yes:
    clc
    ret

confirmMaster:
    mov dx,verifyMsg
    call readSecret
    jmp secretMatches

secretMatches:
    mov cx,[masterLength]
    inc cx
    mov si,masterKey
    mov di,secretBuffer
    repe cmpsb
    pushf
    call clearSecret
    popf
    je .yes
    mov dx,badKeyMsg
    call print
    stc
    ret
.yes:
    clc
    ret

useSecretAsMaster:
    mov cx,[lineLength]
    mov [masterLength],cx
    mov di,masterKey
    push cx
    mov cx,MASTER_CAP
    call zeroBytes
    pop cx
    mov si,secretBuffer
    mov di,masterKey
    rep movsb
    jmp clearSecret

clearSecret:
    mov di,secretBuffer
    mov cx,MASTER_CAP
    jmp zeroBytes

clearTransient:
    mov di,lineBuffer
    mov cx,entries-lineBuffer
    jmp zeroBytes

zeroBytes:
    xor al,al
    rep stosb
    ret

hideAfterEnter:
    mov dx,pauseMsg
    mov di,lineBuffer
    mov cx,1
    xor bx,bx
    call promptLine
    call clearScreen
    mov dx,title
    jmp print

; ZF=1 if the NUL-terminated field is empty or all ASCII spaces.
onlySpaces:
    push si
.next:
    lodsb
    cmp al,' '
    je .next
    or al,al
    pop si
    ret

; ---------- Password generation and strength ----------

generateMenu:
    call generatePassword
    mov dx,generatedMsg
    call print
    mov dx,generated
    call print
    call newline
    mov si,generated
    call showStrength
    jmp hideAfterEnter

; Seed a 16-bit PRNG with the DOS clock and BIOS timer on first use.
; This provides a classroom demonstration of generation, with no CSPRNG claim.
seedRandom:
    cmp word [prngState],0
    jne .done
    xor ah,ah
    int 1Ah
    push dx
    mov ah,2Ch
    int 21h
    pop ax
    xor ax,dx
    xor ax,cx
    jnz .store
    mov ax,0A5C3h
.store:
    mov [prngState],ax
.done:
    ret

; xorshift16 (7,9,8), returns the next word in AX.
randomWord:
    push cx
    push dx
    mov ax,[prngState]
    mov dx,ax
    mov cl,7
    shl dx,cl
    xor ax,dx
    mov dx,ax
    mov cl,9
    shr dx,cl
    xor ax,dx
    mov dx,ax
    mov cl,8
    shl dx,cl
    xor ax,dx
    mov [prngState],ax
    pop dx
    pop cx
    ret

; BX=exclusive upper bound. Return BX in [0,bound), preserving DX.
randomIndex:
    push dx
    call randomWord
    xor dx,dx
    div bx
    mov bx,dx
    pop dx
    ret

generatePassword:
    call seedRandom
    mov di,generated
    xor si,si
.next:
    mov bx,si
    cmp si,4
    jb .useClass
    mov bx,4
    call randomIndex
.useClass:
    xor dx,dx
    mov dl,[classSizes+bx]
    shl bx,1
    mov bp,[classes+bx]
    mov bx,dx
    call randomIndex
    add bx,bp
    mov al,[bx]
    stosb
    inc si
    cmp si,PASS_LEN
    jb .next
    mov byte [di],0
    mov si,PASS_LEN-1
.shuffle:
    mov bx,si
    inc bx
    call randomIndex
    mov al,[generated+si]
    xchg al,[generated+bx]
    mov [generated+si],al
    dec si
    jnz .shuffle
    ret

; DS:SI password. Strong: >=12 chars and all 4 classes. Fair: >=8 and >=2.
showStrength:
    mov dx,strengthMsg
    call print
    xor bx,bx                       ; BL = character class bit mask
    xor cx,cx                       ; length
.next:
    lodsb
    or al,al
    jz .score
    inc cx
    cmp al,'A'
    jb .digit
    cmp al,'Z'
    jbe .upper
    cmp al,'a'
    jb .symbol
    cmp al,'z'
    jbe .lower
    jmp .symbol
.digit:
    cmp al,'0'
    jb .symbol
    cmp al,'9'
    ja .symbol
    or bl,4
    jmp .next
.upper:
    or bl,1
    jmp .next
.lower:
    or bl,2
    jmp .next
.symbol:
    or bl,8
    jmp .next
.score:
    mov dx,weakMsg
    cmp cx,8
    jb .done
    mov al,bl
    dec al
    test bl,al                     ; at least two bits set
    jz .done
    mov dx,fairMsg
    cmp cx,12
    jb .done
    cmp bl,15
    jne .done
    mov dx,strongMsg
.done:
    jmp print

; ---------- File actions and binary vault format ----------
; Byte offset 0: 'D4V1' (format tag), 4: nonce word, 6: master verifier word.
; Offset 8 onward: master-key XOR of count word, count * 135 record bytes,
; and a CRC-16 word, with a public per-file byte mask. Fields are little-endian.

fieldWidths db 30,20,20,15,50

setVaultPaths:
    mov word [pathMain],vaultFile
    mov word [pathTemp],vaultTemp
    mov word [pathBak],vaultBak
    ret

setExportPaths:
    mov word [pathMain],exportFile
    mov word [pathTemp],exportTemp
    mov word [pathBak],exportBak
    ret

saveVault:
    call setVaultPaths
    call writeVaultFile
    or al,al
    jnz fileStatus
    mov byte [dirty],0
    mov dx,savedMsg
    jmp print

loadVault:
    cmp byte [dirty],0
    je .load
    mov dx,loadConfirm
    call confirm
    jc .done
.load:
    call setVaultPaths
    call loadAndInstall
    or al,al
    jnz fileStatus
    mov byte [dirty],0
    mov dx,loadedMsg
    call print
.done:
    ret

exportVault:
    call setExportPaths
    call writeVaultFile
    or al,al
    jnz fileStatus
    mov dx,exportedMsg
    jmp print

importVault:
    mov dx,importMsg
    call confirm
    jc .done
    call setExportPaths
    call loadAndInstall
    or al,al
    jnz fileStatus
    mov byte [dirty],1
    mov dx,importedMsg
    call print
.done:
    ret

loadAndInstall:
    call readVaultFile
    or al,al
    jnz .done
    call decodeVault
    or al,al
    jnz .done
    call installVault
    xor al,al
.done:
    ret

; Shared status: 0 success, 1 missing, 2 incorrect key, 3 damaged, 4 DOS I/O.
fileStatus:
    mov dx,missingMsg
    cmp al,1
    je .show
    mov dx,badKeyMsg
    cmp al,2
    je .show
    mov dx,corruptMsg
    cmp al,3
    je .show
    mov dx,fileErrorMsg
.show:
    jmp print

readVaultFile:
    mov dx,[pathMain]
    mov ax,3D00h
    int 21h
    jnc .open
    cmp ax,2
    jne .ioError
    mov dx,[pathBak]                ; recover the previous file if commit was interrupted
    mov ax,3D00h
    int 21h
    jc .backupError
    mov dx,backupMsg
    call print
.open:
    mov bx,ax
    mov dx,fileBuffer
    mov cx,MAX_FILE+1
    mov ah,3Fh
    int 21h
    pushf
    mov [fileSize],ax
    mov ah,3Eh
    int 21h
    jc .closeError
    popf
    jc .ioError
    mov ax,[fileSize]
    cmp ax,HEADER_SIZE+4
    jb .damaged
    cmp ax,MAX_FILE
    ja .damaged
    cmp word [fileBuffer],'D4'
    jne .damaged
    cmp word [fileBuffer+2],'V1'
    jne .damaged
    xor al,al
    ret
.closeError:
    popf
.ioError:
    mov al,4
    ret
.backupError:
    cmp ax,2
    jne .ioError
    mov al,1
    ret
.damaged:
    mov al,3
    ret

; Stage plaintext in a separate buffer, leaving the live vault unchanged.
buildVault:
    call seedRandom
    call randomWord
    mov word [fileBuffer],'D4'
    mov word [fileBuffer+2],'V1'
    mov [fileBuffer+4],ax
    mov si,masterKey
    mov cx,[masterLength]
    call keyVerifier
    mov [fileBuffer+6],ax
    mov ax,[entryCount]
    mov di,fileBuffer+HEADER_SIZE
    stosw
    mov cx,PasswordEntry_size
    mul cx
    mov cx,ax
    mov si,entries
    rep movsb
    add ax,2
    mov cx,ax
    add ax,HEADER_SIZE+2
    mov [fileSize],ax
    mov si,fileBuffer+HEADER_SIZE
    mov ax,0FFFFh
    call crc16
    stosw
    jmp xorPayload

decodeVault:
    mov si,masterKey
    mov cx,[masterLength]
    call keyVerifier
    cmp ax,[fileBuffer+6]
    jne .badKey
    call xorPayload
    mov ax,[fileBuffer+HEADER_SIZE]
    cmp ax,MAX_ENTRIES
    ja .damaged
    mov cx,PasswordEntry_size
    mul cx
    add ax,HEADER_SIZE+4
    cmp ax,[fileSize]
    jne .damaged
    sub ax,HEADER_SIZE+2
    mov cx,ax
    mov si,fileBuffer+HEADER_SIZE
    mov ax,0FFFFh
    call crc16
    cmp ax,[si]
    jne .damaged
    call validateRecords
    jc .damaged
    xor al,al
    ret
.badKey:
    mov al,2
    ret
.damaged:
    mov al,3
    ret

installVault:
    mov di,entries
    mov cx,MAX_ENTRIES*PasswordEntry_size
    call zeroBytes
    mov si,fileBuffer+HEADER_SIZE
    lodsw
    mov [entryCount],ax
    mov cx,PasswordEntry_size
    mul cx
    mov cx,ax
    mov di,entries
    rep movsb
    ret

validateRecords:
    mov bp,[fileBuffer+HEADER_SIZE]
    mov si,fileBuffer+HEADER_SIZE+2
.nextRecord:
    or bp,bp
    jz .done
    xor bx,bx
.nextField:
    xor cx,cx
    mov cl,[fieldWidths+bx]
    xor dl,dl
.nextByte:
    lodsb
    or al,al
    jz .fieldEnd
    cmp al,' '
    jb .invalid
    je .space
    cmp al,126
    ja .invalid
    mov dl,1
.space:
    loop .nextByte
    jmp .invalid                   ; fixed field has no NUL terminator
.fieldEnd:
    or dl,dl
    jnz .skipPadding
    cmp bx,4                       ; only Notes is optional
    jne .invalid
.skipPadding:
    dec cx
    add si,cx
    inc bx
    cmp bx,5
    jb .nextField
    dec bp
    jmp .nextRecord
.done:
    clc
    ret
.invalid:
    stc
    ret

; A different initial CRC state per file gives a classroom key verifier.
keyVerifier:
    mov ax,[fileBuffer+4]
    xor ax,0FFFFh
    jmp crc16

; CRC-16/IBM reflected polynomial A001h. AX=seed, SI=bytes, CX=length.
; Returns AX and advances SI, preserving DI (used by the file writer).
crc16:
    jcxz .done
.next:
    xor al,[si]
    inc si
    mov bl,8
.bit:
    shr ax,1
    jnc .noMix
    xor ax,0A001h
.noMix:
    dec bl
    jnz .bit
    loop .next
.done:
    ret

; Ciphertext = plaintext XOR masterKey[i mod masterLength] XOR mask[i].
; The public nonce-based mask keeps zero padding from exposing the master
; password verbatim. This classroom scheme is reversible and not secure.
xorPayload:
    mov cx,[fileSize]
    sub cx,HEADER_SIZE
    mov si,fileBuffer+HEADER_SIZE
    xor bx,bx
    mov dx,[fileBuffer+4]
    or dh,1                         ; use an odd step through byte values
.next:
    mov al,[masterKey+bx]
    xor al,dl
    xor [si],al
    add dl,dh
    inc si
    inc bx
    cmp bx,[masterLength]
    jb .keepIndex
    xor bx,bx
.keepIndex:
    loop .next
    ret

writeVaultFile:
    call buildVault
    mov dx,[pathTemp]
    xor cx,cx
    mov ah,3Ch
    int 21h
    jc .ioError
    mov bx,ax
    mov dx,fileBuffer
    mov cx,[fileSize]
    mov ah,40h
    int 21h
    pushf
    mov [bytesWritten],ax              ; preserve the byte count across close
    mov ah,3Eh
    int 21h
    jc .closeError
    popf
    jc .removeTemp
    mov ax,[bytesWritten]
    cmp ax,[fileSize]
    jne .removeTemp
    call commitFile
    jnc .done
.removeTemp:
    mov dx,[pathTemp]
    mov ah,41h
    int 21h
.ioError:
    mov al,4
    ret
.closeError:
    popf
    jmp .removeTemp
.done:
    xor al,al
    ret

; Use DOS renames in one directory. If the new rename fails, attempt to put
; the old file back. A backup remains readable if restoring its name fails.
commitFile:
    mov dx,[pathMain]
    mov ax,4300h
    int 21h
    jnc .stageOld
    cmp ax,2
    jne .fail
    xor bp,bp
    jmp .promote
.stageOld:
    mov dx,[pathBak]
    mov ah,41h
    int 21h
    jnc .renameOld
    cmp ax,2
    jne .fail
.renameOld:
    mov dx,[pathMain]
    mov di,[pathBak]
    mov ah,56h
    int 21h
    jc .fail
    mov bp,1
.promote:
    mov dx,[pathTemp]
    mov di,[pathMain]
    mov ah,56h
    int 21h
    jnc .complete
    or bp,bp
    jz .fail
    mov dx,[pathBak]
    mov di,[pathMain]
    mov ah,56h
    int 21h
.fail:
    stc
    ret
.complete:
    mov dx,[pathBak]
    mov ah,41h
    int 21h
    clc
    ret
