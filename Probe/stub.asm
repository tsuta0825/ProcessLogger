; 非フレーム方式の中継コード (x64 MASM)
;
; 従来はトランポリンを call していたため、対象関数の実行中ずっと自分のフレームが
; スタックに挟まり、例外がそのフレームを通ると対象アプリの例外処理が壊れて落ちた。
;
; 新方式 (戻り先アドレス差し替え):
;   入口 ProbeEnter: 戻り先を控え・記録し、戻り先スロットを ProbeReturn に差し替えて
;     元の関数へ jmp する (call ではない)。対象の実行中スタックに自分のフレームは残らない。
;   戻り ProbeReturn: 対象が正常に ret すると来る。記録し、本当の戻り先へ jmp する。
;
; レジスタ透過性 (重要):
;   MSVC はプロシージャ間レジスタ割り付け (IPRA) により、呼び先が壊さない揮発レジスタ
;   (例: 末端関数が触らない edx) を呼び出しをまたいで保持することがある。例:
;       Add: call internal_square ; add eax,edx   ← edx(=b) が呼び出し後も生きている
;   そのため入口/戻りで C 関数を呼ぶ前後に、揮発レジスタ (rax,rcx,rdx,r8,r9,r11,xmm0-5)
;   をすべて退避・復元し、呼び出し地点/戻り地点のレジスタ状態をそのまま透過させる。
;   唯一 r10 だけを作業用に潰す (標準 ABI で呼び出しをまたいで保持されない・引数でもない)。

EXTERN ProbeOnEnter:PROC        ; uint64 ProbeOnEnter(FuncCtx* ctx, uint64* regs, uint64 frameId)
                                ;   戻り値 rax: 1=戻り先を差し替えた / 0=差し替えない(シャドウ満杯など)
EXTERN ProbeOnExit:PROC         ; uint64 ProbeOnExit(uint64 frameId, uint64 rax) -> 本当の戻り先
EXTERN ProbeReturnHandler:PROC  ; 例外巻き戻しを本当の戻り先へ橋渡しする言語ハンドラ

.code

; ---- 入口 ---------------------------------------------------------------
; 到達時: [rsp]=本当の戻り先, rcx/rdx/r8/r9=引数, [rsp+8..]=スタック引数, r10=FuncCtx*
ProbeEnter PROC FRAME
    sub     rsp, 0C8h
    .allocstack 0C8h
    .endprolog

    mov     [rsp + 20h], rcx            ; regs[0]  (ProbeOnEnter へ渡す連続ブロック)
    mov     [rsp + 28h], rdx            ; regs[1]
    mov     [rsp + 30h], r8             ; regs[2]
    mov     [rsp + 38h], r9             ; regs[3]
    mov     [rsp + 40h], rax            ; 可変長引数の AL など
    mov     [rsp + 48h], r11
    mov     [rsp + 50h], r10            ; FuncCtx*
    movdqa  [rsp + 60h], xmm0
    movdqa  [rsp + 70h], xmm1
    movdqa  [rsp + 80h], xmm2
    movdqa  [rsp + 90h], xmm3
    movdqa  [rsp + 0A0h], xmm4
    movdqa  [rsp + 0B0h], xmm5

    mov     rcx, r10                    ; ctx
    lea     rdx, [rsp + 20h]            ; &regs
    lea     r8,  [rsp + 0C8h]           ; frameId = 戻り先スロットのアドレス (= 到達時 rsp)
    call    ProbeOnEnter                ; rax = 差し替える(1) / しない(0)

    test    rax, rax
    jz      skip_swap
    lea     rcx, [rsp + 0C8h]           ; &戻り先スロット
    lea     rdx, [ProbeReturn]
    mov     [rcx], rdx                  ; 戻り先を ProbeReturn に差し替え
skip_swap:
    movdqa  xmm0, [rsp + 60h]
    movdqa  xmm1, [rsp + 70h]
    movdqa  xmm2, [rsp + 80h]
    movdqa  xmm3, [rsp + 90h]
    movdqa  xmm4, [rsp + 0A0h]
    movdqa  xmm5, [rsp + 0B0h]
    mov     rcx, [rsp + 20h]
    mov     rdx, [rsp + 28h]
    mov     r8,  [rsp + 30h]
    mov     r9,  [rsp + 38h]
    mov     r11, [rsp + 48h]
    mov     r10, [rsp + 50h]            ; ctx (作業用に残す)
    mov     rax, [rsp + 40h]            ; 最後に rax を復元
    add     rsp, 0C8h
    jmp     qword ptr [r10]             ; FuncCtx.trampoline (元の関数) へ。r10 以外は透過
ProbeEnter ENDP

; ---- 戻り ---------------------------------------------------------------
; 到達時: rax=戻り値, xmm0=戻り値(浮動小数), rsp = frameId + 8 (対象が戻り先を pop 済み)
; ret 経由で来るため rsp は 16 の倍数。call 前も 16 の倍数に保つのでフレームは 0xB0。
ProbeReturn PROC FRAME:ProbeReturnHandler
    sub     rsp, 0B0h
    .allocstack 0B0h
    .endprolog

    mov     [rsp + 20h], rax            ; 戻り値 (および呼び出し元が頼る揮発レジスタ) を保全
    mov     [rsp + 28h], rcx
    mov     [rsp + 30h], rdx
    mov     [rsp + 38h], r8
    mov     [rsp + 40h], r9
    mov     [rsp + 48h], r11
    movdqa  [rsp + 50h], xmm0
    movdqa  [rsp + 60h], xmm1
    movdqa  [rsp + 70h], xmm2
    movdqa  [rsp + 80h], xmm3
    movdqa  [rsp + 90h], xmm4
    movdqa  [rsp + 0A0h], xmm5

    lea     rcx, [rsp + 0A8h]           ; frameId = (rsp+0B0h) - 8 = 入口時の rsp
    mov     rdx, rax                    ; 戻り値
    call    ProbeOnExit                 ; -> 本当の戻り先
    mov     r10, rax                    ; realRet (r10 を作業用に潰す)

    movdqa  xmm0, [rsp + 50h]
    movdqa  xmm1, [rsp + 60h]
    movdqa  xmm2, [rsp + 70h]
    movdqa  xmm3, [rsp + 80h]
    movdqa  xmm4, [rsp + 90h]
    movdqa  xmm5, [rsp + 0A0h]
    mov     rax, [rsp + 20h]
    mov     rcx, [rsp + 28h]
    mov     rdx, [rsp + 30h]
    mov     r8,  [rsp + 38h]
    mov     r9,  [rsp + 40h]
    mov     r11, [rsp + 48h]
    add     rsp, 0B0h
    jmp     r10                         ; 本当の呼び出し元へ (r10 以外は透過)
ProbeReturn ENDP

END
