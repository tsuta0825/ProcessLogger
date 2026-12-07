; 非フレーム方式の中継コード (x86 MASM)
;
; x64 版 (stub.asm) の x86 対応。考え方は同じ:
;   入口 ProbeEnter: 本当の戻り先を控え・記録し、戻り先スロットを ProbeReturn に
;     差し替えて元の関数へ jmp する (call ではない)。実行中スタックに自分のフレームを残さない。
;   戻り ProbeReturn: 正常な ret で来る。記録し、本当の戻り先へ飛ぶ。
;
; x86 固有の対応:
;   (1) 呼び出し規約が統一されていない。入口では ecx/edx (fastcall/thiscall の引数) と
;       スタック上の先頭 2 引数を取り込む。ctx は eax で受け渡す (入口時 eax は呼び出し規約上
;       意味を持たない揮発レジスタなので潰してよい)。
;   (2) ret N (stdcall) で戻り時の esp 位置が関数ごとに変わるため、frameId を esp から
;       逆算できない。代わりに ProbeReturn は「戻り直後の esp (espAfter)」を C 側へ渡し、
;       C 側が espAfter より深いシャドウ要素から戻り対象フレームを特定する。
;   (3) 浮動小数・double の戻り値は st(0) に乗る。ProbeOnExit (C 関数) が FPU を触っても
;       壊れないよう、呼び出しの前後で fnsave/frstor により x87 状態ごと退避・復元する。
;   (4) レジスタ透過: C 呼び出しをまたいで eax/ecx/edx を退避・復元する (MSVC の IPRA が
;       揮発レジスタを呼び出しをまたいで保持することがあるため)。ebx/esi/edi/ebp は
;       呼び先が保存するので触らない。フラグは関数の入口/戻りで意味を持たないので保全不要。

.386
.model flat, C

EXTERN ProbeOnEnter:PROC        ; unsigned ProbeOnEnter(FuncCtx* ctx, uint32* regs, uint32 frameId)
                                ;   戻り値 eax: 1=戻り先を差し替えた / 0=差し替えない
EXTERN ProbeOnExit:PROC         ; unsigned ProbeOnExit(uint32 espAfter, uint32 retlo) -> 本当の戻り先

PUBLIC ProbeEnter
PUBLIC ProbeReturn

.code

; ---- 入口 ---------------------------------------------------------------
; 到達時: [esp]=本当の戻り先, eax=FuncCtx*, ecx/edx=引数の可能性, [esp+4..]=スタック引数
ProbeEnter PROC
    push    ebp
    mov     ebp, esp                    ; [ebp+4]=戻り先スロット(=frameId), [ebp+8..]=スタック引数
    sub     esp, 32
    mov     [ebp-4], ecx                ; 揮発レジスタ退避
    mov     [ebp-8], edx
    mov     [ebp-12], eax               ; ctx

    mov     [ebp-32], ecx               ; regs[0] = ecx (fastcall 引数0)
    mov     [ebp-28], edx               ; regs[1] = edx (fastcall 引数1)
    mov     eax, [ebp+8]
    mov     [ebp-24], eax               ; regs[2] = スタック引数0
    mov     eax, [ebp+12]
    mov     [ebp-20], eax               ; regs[3] = スタック引数1

    lea     eax, [ebp+4]                ; frameId = 戻り先スロットのアドレス
    push    eax
    lea     eax, [ebp-32]               ; &regs
    push    eax
    push    dword ptr [ebp-12]          ; ctx
    call    ProbeOnEnter                ; eax = 1(差し替える) / 0(しない)
    add     esp, 12

    test    eax, eax
    jz      ent_skip
    mov     dword ptr [ebp+4], OFFSET ProbeReturn   ; 戻り先を ProbeReturn に差し替え
ent_skip:
    mov     ecx, [ebp-4]                ; 揮発レジスタ復元
    mov     edx, [ebp-8]
    mov     eax, [ebp-12]               ; ctx
    mov     eax, [eax]                  ; eax = ctx->trampoline (offset 0)
    mov     esp, ebp
    pop     ebp
    jmp     eax                         ; 元の関数へ。eax 以外は透過 (eax は入口で揮発)
ProbeEnter ENDP

; ---- 戻り ---------------------------------------------------------------
; 到達時: eax=戻り値(下位), edx=戻り値(上位,64bit戻り時), st(0)=浮動小数戻り値,
;         [esp]=呼び出し元の文脈 (対象が戻り先スロットを pop 済み。espAfter=この時点の esp)
ProbeReturn PROC
    sub     esp, 128                    ; 自前フレーム。espAfter = esp + 128
    mov     [esp], eax                  ; 戻り値(下位) 退避
    mov     [esp+4], edx                ; 戻り値(上位) 退避
    mov     [esp+8], ecx                ; ecx 退避 (IPRA 対策)
    fnsave  [esp+16]                    ; x87 状態 108 バイト (16..123) を退避 (st(0) の浮動小数戻り値を保全)

    mov     eax, esp
    add     eax, 128                    ; espAfter
    mov     edx, [esp]                  ; retlo
    push    edx                         ; 引数2 = retlo
    push    eax                         ; 引数1 = espAfter
    call    ProbeOnExit                 ; eax = 本当の戻り先
    add     esp, 8

    mov     [esp+124], eax              ; realRet をフレーム最上位 (espAfter-4) に置く
    frstor  [esp+16]                    ; x87 状態復元 (st(0) の戻り値が戻る)
    mov     eax, [esp]                  ; 戻り値(下位) 復元
    mov     edx, [esp+4]                ; 戻り値(上位) 復元
    mov     ecx, [esp+8]                ; ecx 復元
    add     esp, 124                    ; esp -> espAfter-4 (realRet を指す)
    ret                                 ; realRet へ。esp -> espAfter, eax/ecx/edx/st0 透過
ProbeReturn ENDP

END
