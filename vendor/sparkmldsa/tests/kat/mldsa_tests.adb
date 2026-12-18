--  Unit, negative, OpenSSL interop, and NIST ACVP FIPS 204 test driver for SPARKMLDSA.
--
--  Usage:
--    mldsa_tests          -> run built-in unit & negative test suite across 44/65/87
--    mldsa_tests --batch  -> read hex commands on stdin for ACVP / OpenSSL cross-testing:
--       KEYGEN     <44|65|87> <seed_hex>
--       SIGN_INT   <44|65|87> <sk_hex> <mprime_hex> <rnd_hex>
--       SIGN_EXT   <44|65|87> <sk_hex> <msg_hex> <ctx_hex> <rnd_hex>
--       SIGN_MU    <44|65|87> <sk_hex> <mu_hex> <rnd_hex>
--       VERIFY_INT <44|65|87> <pk_hex> <mprime_hex> <sig_hex>
--       VERIFY_EXT <44|65|87> <pk_hex> <msg_hex> <ctx_hex> <sig_hex>
--       VERIFY_MU  <44|65|87> <pk_hex> <mu_hex> <sig_hex>

with Ada.Command_Line;
with Ada.Strings.Fixed;
with Ada.Text_IO; use Ada.Text_IO;
with Interfaces;  use Interfaces;
with MLDSA;       use MLDSA;
with MLDSA.Generic_DSA;
with MLDSA.ML_DSA_44;
with MLDSA.ML_DSA_65;
with MLDSA.ML_DSA_87;

procedure MLDSA_Tests is
   Failures : Natural := 0;

   procedure Check (Cond : Boolean; Label : String) is
   begin
      if not Cond then
         Put_Line (Standard_Error, "FAIL: " & Label);
         Failures := Failures + 1;
      end if;
   end Check;

   Hex_Chars : constant array (0 .. 15) of Character := "0123456789abcdef";

   function Hex_Val (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Character'Pos (C) - Character'Pos ('0');
         when 'a' .. 'f' => return Character'Pos (C) - Character'Pos ('a') + 10;
         when 'A' .. 'F' => return Character'Pos (C) - Character'Pos ('A') + 10;
         when others     => raise Constraint_Error with "Bad hex char: " & C;
      end case;
   end Hex_Val;

   function From_Hex (S : String) return Byte_Seq is
   begin
      if S = "-" or S'Length = 0 then
         declare
            Empty : constant Byte_Seq (1 .. 0) := [others => 0];
         begin
            return Empty;
         end;
      end if;
      declare
         Len : constant N32 := N32 (S'Length / 2);
         Res : Byte_Seq (0 .. Len - 1);
      begin
         for I in 0 .. Len - 1 loop
            declare
               P : constant Positive := S'First + Natural (2 * I);
            begin
               Res (I) := Shift_Left (Hex_Val (S (P)), 4) or Hex_Val (S (P + 1));
            end;
         end loop;
         return Res;
      end;
   end From_Hex;

   procedure Put_Hex (B : Byte_Seq) is
      S : String (1 .. Natural (B'Length) * 2);
      P : Positive := 1;
   begin
      for I in B'Range loop
         S (P)     := Hex_Chars (Natural (Shift_Right (B (I), 4)));
         S (P + 1) := Hex_Chars (Natural (B (I) and 16#0F#));
         P := P + 2;
      end loop;
      Put (S);
   end Put_Hex;

   --  Generic built-in unit & negative test suite for a parameter set.
   generic
      Name : String;
      with package DSA is new MLDSA.Generic_DSA (<>);
   procedure Run_Unit_Suite;

   procedure Run_Unit_Suite is
      Xi    : Bytes_32 := [others => 0];
      Rnd0  : constant Bytes_32 := [others => 0];
      Rnd1  : Bytes_32 := [others => 16#5A#];
      PK    : DSA.Public_Key;
      SK    : DSA.Secret_Key;
      Sig1  : DSA.Signature;
      Sig2  : DSA.Signature;
      Sig3  : DSA.Signature;
      OK    : Boolean;
      Msg   : constant Byte_Seq (0 .. 19) := [0 => 16#48#, 1 => 16#65#, 2 => 16#6C#,
                                              3 => 16#6C#, 4 => 16#6F#, others => 16#21#];
      Empty : constant Byte_Seq (1 .. 0) := [others => 0];
      Ctx   : constant Byte_Seq (0 .. 7) := [1, 2, 3, 4, 5, 6, 7, 8];
      Ctx2  : constant Byte_Seq (0 .. 7) := [1, 2, 3, 4, 5, 6, 7, 9];
      Big_C : constant Byte_Seq (0 .. 255) := [others => 16#41#];
      Bad_S : DSA.Signature;
      Bad_K : DSA.Public_Key;
      Bad_SK : DSA.Secret_Key;
   begin
      for I in Xi'Range loop
         Xi (I) := Byte (I);
      end loop;

      DSA.KeyGen_Internal (Xi, PK, SK);
      Check (DSA.SK_Valid (SK), Name & ": SK_Valid");
      Check (DSA.Public_Key_Matches_SK (PK, SK), Name & ": Public_Key_Matches_SK");

      --  Corrupt PK and verify mismatch detected
      Bad_K := PK;
      Bad_K (100) := Bad_K (100) xor 1;
      Check (not DSA.Public_Key_Matches_SK (Bad_K, SK), Name & ": PK mismatch rejected");

      --  Corrupt SK s1/s2 byte to invalid coeff (> 2*eta)
      Bad_SK := SK;
      Bad_SK (128) := 16#FF#;
      Check (not DSA.SK_Valid (Bad_SK), Name & ": invalid SK rejected");
      Check (not DSA.Public_Key_Matches_SK (PK, Bad_SK), Name & ": invalid SK match rejected");

      --  Deterministic sign + verify (empty context)
      DSA.Sign (SK, Msg, DSA.Empty_Context, Rnd0, Sig1, OK);
      Check (OK, Name & ": det sign OK");
      Check (DSA.Verify (PK, Msg, DSA.Empty_Context, Sig1), Name & ": det verify OK");

      --  Determinism check: identical inputs -> byte-identical signature
      DSA.Sign (SK, Msg, DSA.Empty_Context, Rnd0, Sig2, OK);
      Check (OK and then Sig1 = Sig2, Name & ": deterministic reproducibility");

      --  Hedged sign + verify
      DSA.Sign (SK, Msg, DSA.Empty_Context, Rnd1, Sig3, OK);
      Check (OK, Name & ": hedged sign OK");
      Check (DSA.Verify (PK, Msg, DSA.Empty_Context, Sig3), Name & ": hedged verify OK");
      Check (Sig3 /= Sig1, Name & ": hedged differs from deterministic");

      --  Empty message
      DSA.Sign (SK, Empty, DSA.Empty_Context, Rnd0, Sig2, OK);
      Check (OK and then DSA.Verify (PK, Empty, DSA.Empty_Context, Sig2), Name & ": empty msg");

      --  Non-empty context + wrong context rejection + >255 context rejection
      DSA.Sign (SK, Msg, Ctx, Rnd0, Sig2, OK);
      Check (OK, Name & ": ctx sign OK");
      Check (DSA.Verify (PK, Msg, Ctx, Sig2), Name & ": ctx verify OK");
      Check (not DSA.Verify (PK, Msg, Ctx2, Sig2), Name & ": wrong ctx rejected");
      Check (not DSA.Verify (PK, Msg, DSA.Empty_Context, Sig2), Name & ": missing ctx rejected");
      Check (not DSA.Verify (PK, Msg, Big_C, Sig2), Name & ": 256-byte ctx rejected");

      --  Runtime FIPS 204 Algorithm 2 line 1 check on Sign (|ctx| > 255)
      DSA.Sign (SK, Msg, Big_C, Rnd0, Bad_S, OK);
      Check (not OK, Name & ": Sign rejects 256-byte ctx at runtime");
      Check ((for all B of Bad_S => B = 0), Name & ": rejected Sign zeroes Sig");

      --  Tampered t0 inside expanded SK must fail Derive_Public_Key & Public_Key_Matches_SK
      declare
         Bad_SK : DSA.Secret_Key := SK;
         Bad_PK : DSA.Public_Key;
         Der_OK : Boolean;
      begin
         Bad_SK (DSA.Secret_Key_Bytes - 1) := Bad_SK (DSA.Secret_Key_Bytes - 1) xor 1;
         DSA.Derive_Public_Key (Bad_SK, Bad_PK, Der_OK);
         Check (not Der_OK, Name & ": Derive_Public_Key rejects tampered t0");
         Check ((for all B of Bad_PK => B = 0), Name & ": rejected Derive_Public_Key zeroes PK");
         Check (not DSA.Public_Key_Matches_SK (PK, Bad_SK),
                Name & ": Public_Key_Matches_SK rejects tampered t0");
      end;

      --  Tampered signature checks: c_tilde, z, hint padding
      Bad_S := Sig1;
      Bad_S (0) := Bad_S (0) xor 1;
      Check (not DSA.Verify (PK, Msg, DSA.Empty_Context, Bad_S), Name & ": flipped c_tilde");

      Bad_S := Sig1;
      Bad_S (DSA.C_Tilde_Bytes + 10) := Bad_S (DSA.C_Tilde_Bytes + 10) xor 1;
      Check (not DSA.Verify (PK, Msg, DSA.Empty_Context, Bad_S), Name & ": flipped z");

      --  Malformed hint: set cumulative count > Omega
      Bad_S := Sig1;
      Bad_S (DSA.Signature_Bytes - 1) := Byte (DSA.Parameter_Omega + 1);
      Check (not DSA.Verify (PK, Msg, DSA.Empty_Context, Bad_S), Name & ": hint count > omega");

      --  Malformed hint: non-zero padding byte
      Bad_S := Sig1;
      declare
         Hint_Start : constant I32 := DSA.Signature_Bytes - I32 (DSA.Parameter_Omega) - DSA.Parameter_K;
         Last_Cnt   : constant I32 := I32 (Bad_S (DSA.Signature_Bytes - 1));
      begin
         if Last_Cnt < I32 (DSA.Parameter_Omega) then
            Bad_S (Hint_Start + Last_Cnt) := 1;
            Check (not DSA.Verify (PK, Msg, DSA.Empty_Context, Bad_S),
                   Name & ": non-zero hint padding rejected");
         end if;
      end;

      --  Malformed hint: out-of-order indices in first polynomial
      Bad_S := Sig1;
      declare
         Hint_Start : constant I32 := DSA.Signature_Bytes - I32 (DSA.Parameter_Omega) - DSA.Parameter_K;
      begin
         Bad_S (Hint_Start .. DSA.Signature_Bytes - 1) := [others => 0];
         Bad_S (Hint_Start) := 10;
         Bad_S (Hint_Start + 1) := 5;  --  decreasing!
         for I in 0 .. DSA.Parameter_K - 1 loop
            Bad_S (Hint_Start + I32 (DSA.Parameter_Omega) + I) := 2;
         end loop;
         Check (not DSA.Verify (PK, Msg, DSA.Empty_Context, Bad_S),
                Name & ": unsorted hint indices rejected");
      end;

      Put_Line ("PASS: " & Name & " unit & negative checks");
   end Run_Unit_Suite;

   procedure Unit_44 is new Run_Unit_Suite ("ML-DSA-44", MLDSA.ML_DSA_44);
   procedure Unit_65 is new Run_Unit_Suite ("ML-DSA-65", MLDSA.ML_DSA_65);
   procedure Unit_87 is new Run_Unit_Suite ("ML-DSA-87", MLDSA.ML_DSA_87);

   --  Batch protocol handler (for ACVP & OpenSSL cross-testing)
   generic
      with package DSA is new MLDSA.Generic_DSA (<>);
   procedure Handle_Batch_Cmd
     (Cmd : String;
      A1  : String;
      A2  : String;
      A3  : String;
      A4  : String);

   procedure Handle_Batch_Cmd
     (Cmd : String;
      A1  : String;
      A2  : String;
      A3  : String;
      A4  : String)
   is
   begin
      if Cmd = "KEYGEN" then
         declare
            Xi : constant Bytes_32 := From_Hex (A1);
            PK : DSA.Public_Key;
            SK : DSA.Secret_Key;
         begin
            DSA.KeyGen_Internal (Xi, PK, SK);
            Put_Hex (PK);
            Put (" ");
            Put_Hex (SK);
            New_Line;
         end;
      elsif Cmd = "SIGN_INT" then
         declare
            SK  : constant DSA.Secret_Key := From_Hex (A1);
            MP  : constant Byte_Seq := From_Hex (A2);
            Rnd : constant Bytes_32 := From_Hex (A3);
            Sig : DSA.Signature;
            OK  : Boolean;
         begin
            DSA.Sign_Internal (SK, MP, Rnd, Sig, OK);
            if OK then
               Put_Hex (Sig);
               New_Line;
            else
               Put_Line ("ERROR");
            end if;
         end;
      elsif Cmd = "SIGN_EXT" then
         declare
            SK  : constant DSA.Secret_Key := From_Hex (A1);
            Msg : constant Byte_Seq := From_Hex (A2);
            Ctx : constant Byte_Seq := From_Hex (A3);
            Rnd : constant Bytes_32 := From_Hex (A4);
            Sig : DSA.Signature;
            OK  : Boolean;
         begin
            DSA.Sign (SK, Msg, Ctx, Rnd, Sig, OK);
            if OK then
               Put_Hex (Sig);
               New_Line;
            else
               Put_Line ("ERROR");
            end if;
         end;
      elsif Cmd = "SIGN_MU" then
         declare
            SK  : constant DSA.Secret_Key := From_Hex (A1);
            Mu  : constant Bytes_64 := From_Hex (A2);
            Rnd : constant Bytes_32 := From_Hex (A3);
            Sig : DSA.Signature;
            OK  : Boolean;
         begin
            DSA.Sign_Mu (SK, Mu, Rnd, Sig, OK);
            if OK then
               Put_Hex (Sig);
               New_Line;
            else
               Put_Line ("ERROR");
            end if;
         end;
      elsif Cmd = "VERIFY_INT" then
         declare
            PK  : constant DSA.Public_Key := From_Hex (A1);
            MP  : constant Byte_Seq := From_Hex (A2);
            Sig : constant DSA.Signature := From_Hex (A3);
         begin
            Put_Line (if DSA.Verify_Internal (PK, MP, Sig) then "1" else "0");
         end;
      elsif Cmd = "VERIFY_EXT" then
         declare
            PK  : constant DSA.Public_Key := From_Hex (A1);
            Msg : constant Byte_Seq := From_Hex (A2);
            Ctx : constant Byte_Seq := From_Hex (A3);
            Sig : constant DSA.Signature := From_Hex (A4);
         begin
            Put_Line (if DSA.Verify (PK, Msg, Ctx, Sig) then "1" else "0");
         end;
      elsif Cmd = "VERIFY_MU" then
         declare
            PK  : constant DSA.Public_Key := From_Hex (A1);
            Mu  : constant Bytes_64 := From_Hex (A2);
            Sig : constant DSA.Signature := From_Hex (A3);
         begin
            Put_Line (if DSA.Verify_Mu (PK, Mu, Sig) then "1" else "0");
         end;
      else
         Put_Line (Standard_Error, "Unknown cmd: " & Cmd);
      end if;
   end Handle_Batch_Cmd;

   procedure Batch_44 is new Handle_Batch_Cmd (MLDSA.ML_DSA_44);
   procedure Batch_65 is new Handle_Batch_Cmd (MLDSA.ML_DSA_65);
   procedure Batch_87 is new Handle_Batch_Cmd (MLDSA.ML_DSA_87);

   procedure Run_Batch is
      --  Up to 64 KB hex lines (accommodates large ACVP messages + 4896-byte SKs)
      Line : String (1 .. 65536);
      Last : Natural;

      procedure Split
        (S            : String;
         T0, T1, T2, T3, T4, T5 : out Positive;
         L0, L1, L2, L3, L4, L5 : out Natural)
      is
         Pos : Positive := S'First;
         procedure Next_Tok (Start : out Positive; Len : out Natural) is
            Sp : Natural;
         begin
            while Pos <= S'Last and then S (Pos) = ' ' loop
               Pos := Pos + 1;
            end loop;
            Start := Pos;
            if Pos > S'Last then
               Len := 0;
               return;
            end if;
            Sp := Ada.Strings.Fixed.Index (S (Pos .. S'Last), " ");
            if Sp = 0 then
               Len := S'Last - Pos + 1;
               Pos := S'Last + 1;
            else
               Len := Sp - Pos;
               Pos := Sp + 1;
            end if;
         end Next_Tok;
      begin
         Next_Tok (T0, L0);
         Next_Tok (T1, L1);
         Next_Tok (T2, L2);
         Next_Tok (T3, L3);
         Next_Tok (T4, L4);
         Next_Tok (T5, L5);
      end Split;
   begin
      while not End_Of_File loop
         Get_Line (Line, Last);
         if Last > 0 then
            declare
               T0, T1, T2, T3, T4, T5 : Positive;
               L0, L1, L2, L3, L4, L5 : Natural;
            begin
               Split (Line (1 .. Last), T0, T1, T2, T3, T4, T5, L0, L1, L2, L3, L4, L5);
               declare
                  Cmd : constant String := Line (T0 .. T0 + L0 - 1);
                  PS  : constant String := Line (T1 .. T1 + L1 - 1);
                  A1  : constant String := (if L2 > 0 then Line (T2 .. T2 + L2 - 1) else "");
                  A2  : constant String := (if L3 > 0 then Line (T3 .. T3 + L3 - 1) else "");
                  A3  : constant String := (if L4 > 0 then Line (T4 .. T4 + L4 - 1) else "");
                  A4  : constant String := (if L5 > 0 then Line (T5 .. T5 + L5 - 1) else "");
               begin
                  if PS = "44" then
                     Batch_44 (Cmd, A1, A2, A3, A4);
                  elsif PS = "65" then
                     Batch_65 (Cmd, A1, A2, A3, A4);
                  elsif PS = "87" then
                     Batch_87 (Cmd, A1, A2, A3, A4);
                  else
                     Put_Line (Standard_Error, "Unknown param set: " & PS);
                  end if;
               end;
            end;
         end if;
      end loop;
   end Run_Batch;

begin
   if Ada.Command_Line.Argument_Count >= 1
      and then Ada.Command_Line.Argument (1) = "--batch"
   then
      Run_Batch;
   else
      Unit_44;
      Unit_65;
      Unit_87;
      if Failures > 0 then
         Put_Line (Standard_Error, Natural'Image (Failures) & " failures");
         Ada.Command_Line.Set_Exit_Status (1);
      else
         Put_Line ("ALL SPARKMLDSA UNIT TESTS PASSED");
      end if;
   end if;
end MLDSA_Tests;
