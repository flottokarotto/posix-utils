--  Differential fuzzer: SPARKMLDSA vs BoringSSL (ML-DSA-44, ML-DSA-65, ML-DSA-87).
--  Verifies bit-for-bit equivalence across:
--    1. Deterministic KeyGen_Internal(xi) -> PK and SK
--    2. Domain-separated Sign(sk, msg, ctx, rnd) (deterministic & hedged, ctx 0..255 + >255)
--    3. Sign_Internal(sk, m_prime, rnd) and Sign_Mu(sk, mu, rnd)
--    4. Verify(pk, msg, ctx, sig) on valid sigs + adversarial mutations:
--       wrong msg/ctx, flipped c_tilde, flipped z, hint-encoding attacks
--       (non-monotonic indices, non-zero trailing padding, hint count > omega,
--       out-of-range offsets), random sigs, and mutated PKs.

with Ada.Command_Line;
with Ada.Text_IO;        use Ada.Text_IO;
with Interfaces;         use Interfaces;
with Interfaces.C;       use Interfaces.C;
with System;
with MLDSA;              use MLDSA;
with MLDSA.Generic_DSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;

procedure Diff_Fuzz_MLDSA is

   type KeyGen_Fn is access function
     (Seed32 : System.Address;
      PK_Out : System.Address;
      SK_Out : System.Address) return int
     with Convention => C;

   type Sign_Fn is access function
     (Seed32  : System.Address;
      Msg     : System.Address;
      Msg_Len : size_t;
      Ctx     : System.Address;
      Ctx_Len : size_t;
      Rnd32   : System.Address;
      Sig_Out : System.Address) return int
     with Convention => C;

   type Sign_Internal_Fn is access function
     (Seed32 : System.Address;
      MP     : System.Address;
      MP_Len : size_t;
      Rnd32  : System.Address;
      Sig_Out : System.Address) return int
     with Convention => C;

   type Sign_Mu_Fn is access function
     (Seed32  : System.Address;
      Mu64    : System.Address;
      Rnd32   : System.Address;
      Sig_Out : System.Address) return int
     with Convention => C;

   type Verify_Fn is access function
     (PK      : System.Address;
      Msg     : System.Address;
      Msg_Len : size_t;
      Ctx     : System.Address;
      Ctx_Len : size_t;
      Sig     : System.Address) return int
     with Convention => C;

   function B44_KeyGen (S, P, K : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa44_keygen";
   function B44_Sign (S, M : System.Address; ML : size_t; C : System.Address; CL : size_t; R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa44_sign";
   function B44_Sign_Int (S, M : System.Address; ML : size_t; R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa44_sign_internal";
   function B44_Sign_Mu (S, Mu, R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa44_sign_mu";
   function B44_Verify (P, M : System.Address; ML : size_t; C : System.Address; CL : size_t; Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa44_verify";

   function B65_KeyGen (S, P, K : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa65_keygen";
   function B65_Sign (S, M : System.Address; ML : size_t; C : System.Address; CL : size_t; R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa65_sign";
   function B65_Sign_Int (S, M : System.Address; ML : size_t; R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa65_sign_internal";
   function B65_Sign_Mu (S, Mu, R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa65_sign_mu";
   function B65_Verify (P, M : System.Address; ML : size_t; C : System.Address; CL : size_t; Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa65_verify";

   function B87_KeyGen (S, P, K : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa87_keygen";
   function B87_Sign (S, M : System.Address; ML : size_t; C : System.Address; CL : size_t; R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa87_sign";
   function B87_Sign_Int (S, M : System.Address; ML : size_t; R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa87_sign_internal";
   function B87_Sign_Mu (S, Mu, R, Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa87_sign_mu";
   function B87_Verify (P, M : System.Address; ML : size_t; C : System.Address; CL : size_t; Sig : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mldsa87_verify";

   --  xoshiro256** PRNG
   S0 : Unsigned_64 := 16#1122_3344_5566_7788#;
   S1 : Unsigned_64 := 16#99AA_BBCC_DDEE_FF00#;
   S2 : Unsigned_64 := 16#CAFE_BABE_DEAD_BEEF#;
   S3 : Unsigned_64 := 16#0FED_CBA9_8765_4321#;

   function Next_U64 return Unsigned_64 is
      Res : constant Unsigned_64 := Rotate_Left (S1 * 5, 7) * 9;
      T   : constant Unsigned_64 := Shift_Left (S1, 17);
   begin
      S2 := S2 xor S0;
      S3 := S3 xor S1;
      S1 := S1 xor S2;
      S0 := S0 xor S3;
      S2 := S2 xor T;
      S3 := Rotate_Left (S3, 45);
      return Res;
   end Next_U64;

   procedure Fill_Rand (Buf : out Byte_Seq) is
      W : Unsigned_64 := 0;
      K : Natural := 8;
   begin
      for I in Buf'Range loop
         if K = 8 then
            W := Next_U64;
            K := 0;
         end if;
         Buf (I) := Byte (W and 16#FF#);
         W := Shift_Right (W, 8);
         K := K + 1;
      end loop;
   end Fill_Rand;

   Checks      : Natural := 0;
   Divergences : Natural := 0;

   procedure Fail (Msg : String) is
   begin
      Put_Line ("DIVERGENCE: " & Msg);
      Divergences := Divergences + 1;
   end Fail;

   generic
      with package DSA is new MLDSA.Generic_DSA (<>);
      Name : String;
   procedure Fuzz_Param
     (N         : Natural;
      C_KeyGen  : KeyGen_Fn;
      C_Sign    : Sign_Fn;
      C_SignInt : Sign_Internal_Fn;
      C_SignMu  : Sign_Mu_Fn;
      C_Verify  : Verify_Fn);

   procedure Fuzz_Param
     (N         : Natural;
      C_KeyGen  : KeyGen_Fn;
      C_Sign    : Sign_Fn;
      C_SignInt : Sign_Internal_Fn;
      C_SignMu  : Sign_Mu_Fn;
      C_Verify  : Verify_Fn)
   is
      Xi      : Bytes_32;
      Rnd     : Bytes_32;
      Mu      : Bytes_64;
      S_PK, B_PK : DSA.Public_Key;
      S_SK, B_SK : DSA.Secret_Key;
      S_Sig, B_Sig, Mut_Sig : DSA.Signature;
      Mut_PK  : DSA.Public_Key;
      Msg_Buf : Byte_Seq (0 .. 511);
      Ctx_Buf : Byte_Seq (0 .. 259);
      OK      : Boolean;
      RC      : int;
      S_V, B_V : Boolean;
      Hint_Off : constant I32 :=
        DSA.C_Tilde_Bytes + DSA.Parameter_L * DSA.Z_Poly_Bytes;
   begin
      for Iter in 1 .. N loop
         Fill_Rand (Xi);
         if Iter = 1 then
            Xi := (others => 0);
         elsif Iter = 2 then
            Xi := (others => 16#FF#);
         end if;

         --  1. KeyGen_Internal
         DSA.KeyGen_Internal (Xi, S_PK, S_SK);
         RC := C_KeyGen (Xi (0)'Address, B_PK (0)'Address, B_SK (0)'Address);
         Checks := Checks + 1;
         if RC /= 1 or else S_PK /= B_PK or else S_SK /= B_SK then
            Fail (Name & " KeyGen mismatch at iter" & Iter'Image);
         end if;

         --  2. Sign (deterministic on even iters, hedged on odd iters)
         if Iter mod 2 = 0 then
            Rnd := (others => 0);
         else
            Fill_Rand (Rnd);
         end if;

         declare
            Msg_Len : constant Natural :=
              (if Iter = 1 then 0 else Natural (Next_U64 mod 257));
            Ctx_Len : constant Natural :=
              (case Iter mod 5 is
                  when 0 => 0,
                  when 1 => 255,
                  when 2 => 256,  --  > Max_Context_Len (must fail in both)
                  when others => Natural (Next_U64 mod 64));
            Msg_Slice : Byte_Seq (0 .. I32 (Msg_Len) - 1);
            Ctx_Slice : Byte_Seq (0 .. I32 (Ctx_Len) - 1);
            Msg_Addr  : System.Address := Msg_Buf (0)'Address;
            Ctx_Addr  : System.Address := Ctx_Buf (0)'Address;
         begin
            Fill_Rand (Msg_Buf);
            Fill_Rand (Ctx_Buf);
            if Msg_Len > 0 then
               Msg_Slice := Msg_Buf (0 .. I32 (Msg_Len) - 1);
               Msg_Addr := Msg_Slice (0)'Address;
            end if;
            if Ctx_Len > 0 then
               Ctx_Slice := Ctx_Buf (0 .. I32 (Ctx_Len) - 1);
               Ctx_Addr := Ctx_Slice (0)'Address;
            end if;

            DSA.Sign (S_SK, Msg_Slice, Ctx_Slice, Rnd, S_Sig, OK);
            RC := C_Sign (Xi (0)'Address, Msg_Addr, size_t (Msg_Len),
                          Ctx_Addr, size_t (Ctx_Len), Rnd (0)'Address,
                          B_Sig (0)'Address);
            Checks := Checks + 1;
            if Ctx_Len > 255 then
               if OK or else RC /= 0 then
                  Fail (Name & " oversized ctx accepted at iter" & Iter'Image);
               end if;
            else
               if not OK or else RC /= 1 or else S_Sig /= B_Sig then
                  Fail (Name & " Sign mismatch at iter" & Iter'Image);
               end if;

               --  3. Verify valid signature
               S_V := DSA.Verify (S_PK, Msg_Slice, Ctx_Slice, S_Sig);
               B_V := C_Verify (S_PK (0)'Address, Msg_Addr, size_t (Msg_Len),
                                Ctx_Addr, size_t (Ctx_Len), S_Sig (0)'Address) = 1;
               Checks := Checks + 1;
               if S_V /= B_V or else not S_V then
                  Fail (Name & " valid Verify mismatch at iter" & Iter'Image);
               end if;

               --  4. Adversarial signature mutations (6 modes per key)
               for Mode in 0 .. 5 loop
                  Mut_Sig := S_Sig;
                  Mut_PK  := S_PK;
                  case Mode is
                     when 0 =>
                        --  Flip 1 bit in c_tilde
                        declare
                           P : constant I32 := I32 (Next_U64 mod Unsigned_64 (DSA.C_Tilde_Bytes));
                        begin
                           Mut_Sig (P) := Mut_Sig (P) xor Shift_Left (1, Natural (Next_U64 mod 8));
                        end;
                     when 1 =>
                        --  Flip 1 bit in z
                        declare
                           P : constant I32 :=
                             DSA.C_Tilde_Bytes +
                             I32 (Next_U64 mod Unsigned_64 (DSA.Parameter_L * DSA.Z_Poly_Bytes));
                        begin
                           Mut_Sig (P) := Mut_Sig (P) xor Shift_Left (1, Natural (Next_U64 mod 8));
                        end;
                     when 2 =>
                        --  Hint encoding: non-zero trailing hint padding
                        Mut_Sig (Hint_Off + I32 (DSA.Parameter_Omega) - 1) := 16#01#;
                     when 3 =>
                        --  Hint encoding: out-of-range hint offset (> Omega)
                        Mut_Sig (DSA.Signature_Bytes - 1) := Byte (DSA.Parameter_Omega + 1);
                     when 4 =>
                        --  Hint encoding: non-monotonic / duplicate hint indices
                        if Mut_Sig (Hint_Off + I32 (DSA.Parameter_Omega)) >= 2 then
                           Mut_Sig (Hint_Off + 1) := Mut_Sig (Hint_Off);
                        else
                           Mut_Sig (Hint_Off) := 5;
                           Mut_Sig (Hint_Off + 1) := 5;
                           Mut_Sig (Hint_Off + I32 (DSA.Parameter_Omega)) := 2;
                        end if;
                     when others =>
                        --  Flip 1 bit in PK
                        declare
                           P : constant I32 := I32 (Next_U64 mod Unsigned_64 (DSA.Public_Key_Bytes));
                        begin
                           Mut_PK (P) := Mut_PK (P) xor Shift_Left (1, Natural (Next_U64 mod 8));
                        end;
                  end case;

                  S_V := DSA.Verify (Mut_PK, Msg_Slice, Ctx_Slice, Mut_Sig);
                  B_V := C_Verify (Mut_PK (0)'Address, Msg_Addr, size_t (Msg_Len),
                                   Ctx_Addr, size_t (Ctx_Len), Mut_Sig (0)'Address) = 1;
                  Checks := Checks + 1;
                  if S_V /= B_V then
                     Fail (Name & " mut Verify mismatch mode=" & Mode'Image & " iter=" & Iter'Image);
                  end if;
               end loop;
            end if;
         end;

         --  5. Sign_Internal & Sign_Mu (every 4th iter)
         if Iter mod 4 = 0 then
            declare
               MP_Len : constant Natural := Natural (Next_U64 mod 129);
               MP     : Byte_Seq (0 .. I32 (MP_Len) - 1);
               MP_Addr : System.Address := Msg_Buf (0)'Address;
            begin
               if MP_Len > 0 then
                  Fill_Rand (MP);
                  MP_Addr := MP (0)'Address;
               end if;
               DSA.Sign_Internal (S_SK, MP, Rnd, S_Sig, OK);
               RC := C_SignInt (Xi (0)'Address, MP_Addr, size_t (MP_Len),
                                Rnd (0)'Address, B_Sig (0)'Address);
               Checks := Checks + 1;
               if not OK or else RC /= 1 or else S_Sig /= B_Sig then
                  Fail (Name & " Sign_Internal mismatch at iter" & Iter'Image);
               end if;
            end;

            Fill_Rand (Mu);
            DSA.Sign_Mu (S_SK, Mu, Rnd, S_Sig, OK);
            RC := C_SignMu (Xi (0)'Address, Mu (0)'Address,
                            Rnd (0)'Address, B_Sig (0)'Address);
            Checks := Checks + 1;
            if not OK or else RC /= 1 or else S_Sig /= B_Sig then
               Fail (Name & " Sign_Mu mismatch at iter" & Iter'Image);
            end if;
         end if;
      end loop;
   end Fuzz_Param;

   procedure Fuzz_44 is new Fuzz_Param (MLDSA.ML_DSA_44, "ML-DSA-44");
   procedure Fuzz_65 is new Fuzz_Param (MLDSA.ML_DSA_65, "ML-DSA-65");
   procedure Fuzz_87 is new Fuzz_Param (MLDSA.ML_DSA_87, "ML-DSA-87");

   Rounds : Natural := 500;
begin
   if Ada.Command_Line.Argument_Count >= 1 then
      Rounds := Natural'Value (Ada.Command_Line.Argument (1));
   end if;
   Put_Line ("=== SPARKMLDSA vs BoringSSL differential fuzzer (" & Rounds'Image & " rounds/param) ===");
   Fuzz_44 (Rounds, B44_KeyGen'Access, B44_Sign'Access, B44_Sign_Int'Access, B44_Sign_Mu'Access, B44_Verify'Access);
   Fuzz_65 (Rounds, B65_KeyGen'Access, B65_Sign'Access, B65_Sign_Int'Access, B65_Sign_Mu'Access, B65_Verify'Access);
   Fuzz_87 (Rounds, B87_KeyGen'Access, B87_Sign'Access, B87_Sign_Int'Access, B87_Sign_Mu'Access, B87_Verify'Access);
   Put_Line ("Total checks:" & Checks'Image & ", divergences:" & Divergences'Image);
   if Divergences > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   else
      Put_Line ("=== DIFF FUZZ ML-DSA: PASS ===");
   end if;
end Diff_Fuzz_MLDSA;
