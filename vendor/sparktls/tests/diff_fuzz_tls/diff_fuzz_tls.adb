--  In-Process BoringSSL TLS Differential Fuzzing Suite (Modes 1–4)
--  Compiled with -gnata (all SPARK contracts checked at runtime!).
--
--    Mode 1: Server-Side ClientHello & Record-Framing Differential Fuzzer
--            (SPARKTLS Server vs BoringSSL Server on structure-aware + havoc
--             mutations of real TLS 1.3 / TLS 1.3 PQ / TLS 1.2 ClientHellos).
--    Mode 2: Client-Side ServerHello / HRR / TLS 1.2 Flight Differential Fuzzer
--            (SPARKTLS Client vs BoringSSL Client receiving identically mutated
--             matching ServerHellos, checking Accept vs Reject & downgrade traps).
--    Mode 3: Authenticated Post-Encryption Handshake & Record-Layer Mutator
--            (Real-key MITM mutating plaintext inner records & re-encrypting
--             with valid AEAD tags, checking zero -gnata crashes + terminal
--             Error_State scrubbing).
--    Mode 4: Bidirectional Live Interop, Resumption (TLS 1.3 PSK + TLS 1.2
--            RFC 5077), KeyUpdate, mTLS, PQ (X25519MLKEM768), Randomized
--            Chunking, Clean Shutdown, and Byte-for-Byte Exporter Parity
--            (SPARKTLS <-> BoringSSL).

with Ada.Command_Line;
with Ada.Exceptions;
with Ada.Text_IO;             use Ada.Text_IO;
with Interfaces;              use Interfaces;
with Interfaces.C;            use Interfaces.C;
with System;
with SPARKNaCl;               use SPARKNaCl;
with SPARKTLS;                use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.Server;
with SPARKTLS.Records;
with SPARKTLS.Records.TLS12;
with SPARKTLS.Credentials;
with SPARKTLS.Cert_Verify;
with SPARKTLS.Ticket_Keys;
with SPARKTLS.RBG;
with SPARKTLS.Test_Support;
with Test_Pool;
with BSSL_TLS_Binding;        use BSSL_TLS_Binding;
with X509;

procedure Diff_Fuzz_TLS is
   package TS renames SPARKTLS.Test_Support;

   --  Valid time inside tests/certs/*.crt (Dec 10 2026 .. Dec 10 2027)
   function Valid_Now return X509.Date_Time is
     ((Year => 2027, Month => 1, Day => 15, Hour => 12, Minute => 0, Second => 0));

   P256_Cert : constant String := "tests/certs/p256.crt";
   P256_Key  : constant String := "tests/certs/p256.key";
   RSA_Cert  : constant String := "tests/certs/rsa.crt";
   RSA_Key   : constant String := "tests/certs/rsa.key";

   type Id_Ptr is access all Identity;
   type Trust_Ptr is access all Trust_Store;

   G_P256_Id : Id_Ptr := null;
   G_RSA_Id  : Id_Ptr := null;
   G_Trust   : Trust_Ptr := null;

   --  Deterministic PRNG (Xoshiro/SplitMix64)
   RNG : Unsigned_64 := 16#59A2_34F1_B8C7_E601#;

   function Next_U64 return Unsigned_64 is
      Z : Unsigned_64;
   begin
      RNG := RNG + 16#9E37_79B9_7F4A_7C15#;
      Z := RNG;
      Z := (Z xor Shift_Right (Z, 30)) * 16#BF58_476D_1CE4_E5B9#;
      Z := (Z xor Shift_Right (Z, 27)) * 16#94D0_49BB_1331_11EB#;
      return Z xor Shift_Right (Z, 31);
   end Next_U64;

   function Rand_Range (Lo, Hi : Natural) return Natural is
   begin
      if Hi <= Lo then
         return Lo;
      end if;
      return Lo + Natural (Next_U64 mod Unsigned_64 (Hi - Lo + 1));
   end Rand_Range;

   function Rand_Byte return Byte is (Byte (Next_U64 and 16#FF#));

   function Hex_Of (B : Byte_Seq; Max_Bytes : N32 := 24) return String is
      Hex : constant String (1 .. 16) := "0123456789abcdef";
      Lim : constant N32 := N32'Min (N32 (B'Length), Max_Bytes);
      Out_S : String (1 .. Natural (Lim) * 2);
   begin
      for I in N32 range 0 .. Lim - 1 loop
         declare
            V : constant Natural := Natural (B (B'First + I));
         begin
            Out_S (Natural (I) * 2 + 1) := Hex (V / 16 + 1);
            Out_S (Natural (I) * 2 + 2) := Hex (V mod 16 + 1);
         end;
      end loop;
      return Out_S;
   end Hex_Of;

   function Secrets_Zeroed (S : Session) return Boolean is
      Z32 : constant Bytes_32 := (others => 0);
      Z12 : constant Bytes_12 := (others => 0);
      CK  : constant Traffic_Keys := TS.Client_Keys (S);
      SK  : constant Traffic_Keys := TS.Server_Keys (S);
   begin
      return CK.Key = Z32 and then CK.IV = Z12
        and then SK.Key = Z32 and then SK.IV = Z12
        and then TS.App_Data_Zeroed (S);
   end Secrets_Zeroed;

   procedure Feed_All (S : in out Session; Data : Byte_Seq) is
      Pos : N32 := Data'First;
      Fed : N32;
   begin
      while Pos <= Data'Last loop
         Feed_Ciphertext (S, Data (Pos .. Data'Last), Fed);
         exit when Fed = 0;
         Pos := Pos + Fed;
      end loop;
   end Feed_All;

   procedure Feed_Chunked (S : in out Session; Data : Byte_Seq; Max_Chunk : N32) is
      Pos  : N32 := Data'First;
      Last : N32;
      Fed  : N32;
   begin
      while Pos <= Data'Last loop
         declare
            Step : constant N32 :=
              N32 (Rand_Range (1, Natural (N32'Min (Max_Chunk, Data'Last - Pos + 1))));
         begin
            Last := Pos + Step - 1;
            Feed_Ciphertext (S, Data (Pos .. Last), Fed);
            exit when Fed = 0;
            Pos := Pos + Fed;
         end;
      end loop;
   end Feed_Chunked;

   procedure Drain_All (S : in out Session; Buf : out Byte_Seq; Filled : out N32) is
      Chunk : Byte_Seq (0 .. 4095);
      N     : N32;
   begin
      Buf := (others => 0);
      Filled := 0;
      loop
         Drain_Ciphertext (S, Chunk, N);
         exit when N = 0;
         for I in N32 range 0 .. N - 1 loop
            if Filled <= Buf'Last then
               Buf (Filled) := Chunk (I);
               Filled := Filled + 1;
            end if;
         end loop;
      end loop;
   end Drain_All;

   procedure Build_Enc_13
     (Keys    : in out Traffic_Keys;
      Inner   : in Byte;
      Payload : in Byte_Seq;
      Out_Rec : out Byte_Seq;
      Out_Len : out N32)
   is
      Buf : IO_Buffer;
      N   : N32;
   begin
      Out_Rec := (others => 0);
      Out_Len := 0;
      Records.Build_Encrypted_Record (Payload, Inner, Keys, Buf, N);
      if N > 0 and then N <= N32 (Out_Rec'Length) then
         for I in N32 range 0 .. N - 1 loop
            Out_Rec (Out_Rec'First + I) := Byte (Buf.Storage (Ix (I)));
         end loop;
         Out_Len := N;
      end if;
   end Build_Enc_13;

   Total_Fail : Natural := 0;
   Total_Pass : Natural := 0;

   procedure Check (Name : String; OK : Boolean) is
   begin
      if OK then
         Total_Pass := Total_Pass + 1;
         Put_Line ("  PASS: " & Name);
      else
         Total_Fail := Total_Fail + 1;
         Put_Line ("  FAIL: " & Name);
      end if;
   end Check;

   ----------------------------------------------------------------------------
   --  Shared Mutation Engine for TLS Record + Handshake Buffers
   ----------------------------------------------------------------------------
   --  Applies a structure-aware or havoc mutation indexed by Op (0 .. 25)
   --  to Buf (0 .. Len - 1), updating Len and returning a short tag name.
   procedure Mutate_TLS_Flight
     (Buf    : in out Byte_Seq;
      Len    : in out N32;
      Op     : in Natural;
      Is_CH  : in Boolean)
   is
      Rec_Frag_Len : N32 := (if Len >= 5 then N32 (Buf (3)) * 256 + N32 (Buf (4)) else 0);
      HS_Len       : N32 :=
        (if Len >= 9 then N32 (Buf (6)) * 65536 + N32 (Buf (7)) * 256 + N32 (Buf (8)) else 0);

      procedure Recompute_Lengths (New_Total : N32) is
         F_Len : constant N32 := (if New_Total >= 5 then New_Total - 5 else 0);
         H_Len : constant N32 := (if New_Total >= 9 then New_Total - 9 else 0);
      begin
         Len := New_Total;
         if New_Total >= 5 then
            Buf (3) := Byte ((F_Len / 256) mod 256);
            Buf (4) := Byte (F_Len mod 256);
         end if;
         if New_Total >= 9 then
            Buf (6) := Byte ((H_Len / 65536) mod 256);
            Buf (7) := Byte ((H_Len / 256) mod 256);
            Buf (8) := Byte (H_Len mod 256);
         end if;
      end Recompute_Lengths;
   begin
      if Len < 12 then
         return;
      end if;
      case Op mod 26 is
         when 0 =>
            --  Mutate record content type (invalid / alert / appdata / CCS)
            declare
               CTs : constant array (0 .. 5) of Byte := (0, 16#14#, 16#15#, 16#17#, 16#18#, 16#FF#);
            begin
               Buf (0) := CTs (Rand_Range (0, 5));
            end;
         when 1 =>
            --  Mutate outer record legacy_version
            declare
               Majors : constant array (0 .. 4) of Byte := (0, 2, 3, 3, 4);
               Minors : constant array (0 .. 4) of Byte := (0, 0, 0, 4, 5);
               K : constant Natural := Rand_Range (0, 4);
            begin
               Buf (1) := Majors (K);
               Buf (2) := Minors (K);
            end;
         when 2 =>
            --  Mutate handshake legacy_version (offset 9..10)
            declare
               Vers : constant array (0 .. 5) of Unsigned_16 :=
                 (16#0200#, 16#0300#, 16#0301#, 16#0302#, 16#0304#, 16#FFFF#);
               V : constant Unsigned_16 := Vers (Rand_Range (0, 5));
            begin
               Buf (9)  := Byte (Shift_Right (V, 8) and 16#FF#);
               Buf (10) := Byte (V and 16#FF#);
            end;
         when 3 =>
            --  Flip random bit in handshake header or random or session_id
            declare
               Pos : constant N32 := N32 (Rand_Range (5, Natural (N32'Min (Len - 1, 75))));
            begin
               Buf (Pos) := Buf (Pos) xor Byte (Shift_Left (Unsigned_8'(1), Rand_Range (0, 7)));
            end;
         when 4 =>
            --  Flip 1..3 random bytes anywhere in the body
            for K in 1 .. Rand_Range (1, 3) loop
               declare
                  Pos : constant N32 := N32 (Rand_Range (9, Natural (Len - 1)));
               begin
                  Buf (Pos) := Buf (Pos) xor Byte (Rand_Range (1, 255));
               end;
            end loop;
         when 5 =>
            --  Truncate record body (keep record header claiming original or shorter len)
            declare
               Cut : constant N32 := N32 (Rand_Range (1, Natural (N32'Min (Len - 6, 40))));
            begin
               if Rand_Range (0, 1) = 0 then
                  Recompute_Lengths (Len - Cut);
               else
                  --  Record length matches truncated bytes, but HS length still claims original!
                  Len := Len - Cut;
                  Buf (3) := Byte (((Len - 5) / 256) mod 256);
                  Buf (4) := Byte ((Len - 5) mod 256);
               end if;
            end;
         when 6 =>
            --  Append 1..8 trailing garbage bytes INSIDE record & HS length
            declare
               Extra : constant N32 := N32 (Rand_Range (1, 8));
            begin
               if Len + Extra <= N32 (Buf'Length) then
                  for I in N32 range 0 .. Extra - 1 loop
                     Buf (Len + I) := Rand_Byte;
                  end loop;
                  Recompute_Lengths (Len + Extra);
               end if;
            end;
         when 7 =>
            --  Append trailing garbage byte in record AFTER HS message (coalesced junk)
            if Len + 2 <= N32 (Buf'Length) then
               Buf (Len)     := Rand_Byte;
               Buf (Len + 1) := Rand_Byte;
               Len := Len + 2;
               Buf (3) := Byte (((Len - 5) / 256) mod 256);
               Buf (4) := Byte ((Len - 5) mod 256);
            end if;
         when 8 =>
            --  Zero-length record fragment (5 bytes: 16 03 03 00 00)
            Buf (3) := 0;
            Buf (4) := 0;
            Len := 5;
         when 9 =>
            --  Oversized record length claim (16385..20000)
            declare
               Bad_L : constant N32 := N32 (Rand_Range (16385, 20000));
            begin
               Buf (3) := Byte ((Bad_L / 256) mod 256);
               Buf (4) := Byte (Bad_L mod 256);
            end;
         when 10 =>
            --  Mutate session_id length byte (offset 43) to invalid (>32 or mismatched)
            if Len > 44 then
               declare
                  Bad_S : constant array (0 .. 4) of Byte := (33, 64, 255, 1, 0);
               begin
                  Buf (43) := Bad_S (Rand_Range (0, 4));
               end;
            end if;
         when 11 =>
            --  Mutate session_id bytes (offset 44..)
            if Len > 46 and then Buf (43) > 0 then
               declare
                  SL : constant N32 := N32'Min (N32 (Buf (43)), Len - 44);
               begin
                  if SL > 0 then
                     declare
                        Idx : constant N32 := 44 + N32 (Rand_Range (0, Natural (SL - 1)));
                     begin
                        Buf (Idx) := Buf (Idx) xor 16#55#;
                     end;
                  end if;
               end;
            end if;
         when 12 =>
            --  Prepend a ChangeCipherSpec record (0x14 03 03 00 01 01) before flight!
            if Len + 6 <= N32 (Buf'Length) then
               for I in reverse N32 range 0 .. Len - 1 loop
                  Buf (I + 6) := Buf (I);
               end loop;
               Buf (0 .. 5) := (16#14#, 16#03#, 16#03#, 16#00#, 16#01#, 16#01#);
               Len := Len + 6;
            end if;
         when 13 =>
            --  Split the single handshake record into 2 TLS records at a random offset
            if Len > 12 and then Len + 5 <= N32 (Buf'Length) and then Rec_Frag_Len = Len - 5 then
               declare
                  Split : constant N32 := N32 (Rand_Range (1, Natural (Rec_Frag_Len - 1)));
                  Rem_L : constant N32 := Rec_Frag_Len - Split;
                  Tmp   : Byte_Seq (0 .. Rem_L - 1);
               begin
                  for I in N32 range 0 .. Rem_L - 1 loop
                     Tmp (I) := Buf (5 + Split + I);
                  end loop;
                  Buf (3) := Byte ((Split / 256) mod 256);
                  Buf (4) := Byte (Split mod 256);
                  Buf (5 + Split)     := 16#16#;
                  Buf (5 + Split + 1) := Buf (1);
                  Buf (5 + Split + 2) := Buf (2);
                  Buf (5 + Split + 3) := Byte ((Rem_L / 256) mod 256);
                  Buf (5 + Split + 4) := Byte (Rem_L mod 256);
                  for I in N32 range 0 .. Rem_L - 1 loop
                     Buf (10 + Split + I) := Tmp (I);
                  end loop;
                  Len := Len + 5;
               end;
            end if;
         when 14 =>
            --  Split record with an interleaved CCS record right in the middle!
            if Len > 12 and then Len + 11 <= N32 (Buf'Length) and then Rec_Frag_Len = Len - 5 then
               declare
                  Split : constant N32 := N32 (Rand_Range (1, Natural (Rec_Frag_Len - 1)));
                  Rem_L : constant N32 := Rec_Frag_Len - Split;
                  Tmp   : Byte_Seq (0 .. Rem_L - 1);
               begin
                  for I in N32 range 0 .. Rem_L - 1 loop
                     Tmp (I) := Buf (5 + Split + I);
                  end loop;
                  Buf (3) := Byte ((Split / 256) mod 256);
                  Buf (4) := Byte (Split mod 256);
                  Buf (5 + Split .. 5 + Split + 5) :=
                    (16#14#, 16#03#, 16#03#, 16#00#, 16#01#, 16#01#);
                  Buf (11 + Split)     := 16#16#;
                  Buf (11 + Split + 1) := Buf (1);
                  Buf (11 + Split + 2) := Buf (2);
                  Buf (11 + Split + 3) := Byte ((Rem_L / 256) mod 256);
                  Buf (11 + Split + 4) := Byte (Rem_L mod 256);
                  for I in N32 range 0 .. Rem_L - 1 loop
                     Buf (16 + Split + I) := Tmp (I);
                  end loop;
                  Len := Len + 11;
               end;
            end if;
         when 15 =>
            --  Mutate compression_methods (non-zero compression)
            if Len > 50 and then Buf (43) <= 32 then
               declare
                  Off : N32 := 44 + N32 (Buf (43));
               begin
                  if Is_CH then
                     if Off + 2 < Len then
                        declare
                           CS_Len : constant N32 := N32 (Buf (Off)) * 256 + N32 (Buf (Off + 1));
                        begin
                           Off := Off + 2 + CS_Len;
                           if Off + 1 < Len then
                              Buf (Off + 1) := Byte (Rand_Range (1, 255));
                           end if;
                        end;
                     end if;
                  else
                     --  ServerHello: cipher_suite(2) + compression_method(1)
                     if Off + 2 < Len then
                        Buf (Off + 2) := Byte (Rand_Range (1, 255));
                     end if;
                  end if;
               end;
            end if;
         when 16 =>
            --  Mutate cipher_suite(s)
            if Len > 50 and then Buf (43) <= 32 then
               declare
                  Off : constant N32 := 44 + N32 (Buf (43));
               begin
                  if Is_CH and then Off + 3 < Len then
                     --  Odd cipher_suites length or bogus suite
                     if Rand_Range (0, 1) = 0 then
                        Buf (Off + 1) := Buf (Off + 1) xor 16#01#;
                     else
                        Buf (Off + 2) := 16#BA#;
                        Buf (Off + 3) := 16#AD#;
                     end if;
                  elsif not Is_CH and then Off + 1 < Len then
                     Buf (Off)     := 16#00#;
                     Buf (Off + 1) := Byte (Rand_Range (1, 60));
                  end if;
               end;
            end if;
         when 17 =>
            --  Inject RFC 8446 4.1.3 downgrade canary into ServerHello.random (offset 35..42)
            --  or HRR magic random (offset 11..42)
            if not Is_CH and then Len >= 43 then
               if Rand_Range (0, 1) = 0 then
                  --  TLS 1.2 downgrade sentinel: "DOWNGRD\x01"
                  Buf (35 .. 42) :=
                    (16#44#, 16#4F#, 16#57#, 16#4E#, 16#47#, 16#52#, 16#44#, 16#01#);
               else
                  --  TLS 1.1 downgrade sentinel: "DOWNGRD\x00"
                  Buf (35 .. 42) :=
                    (16#44#, 16#4F#, 16#57#, 16#4E#, 16#47#, 16#52#, 16#44#, 16#00#);
               end if;
            elsif Is_CH and then Len > 60 then
               --  Corrupt extensions length field in CH
               declare
                  Off : N32 := 44 + N32 (Buf (43));
               begin
                  if Off + 2 < Len then
                     Off := Off + 2 + (N32 (Buf (Off)) * 256 + N32 (Buf (Off + 1)));
                     if Off + 1 < Len then
                        Off := Off + 1 + N32 (Buf (Off));
                        if Off + 1 < Len then
                           Buf (Off + 1) := Buf (Off + 1) xor Byte (Rand_Range (1, 15));
                        end if;
                     end if;
                  end if;
               end;
            end if;
         when 18 =>
            --  Mutate an extension inside the extensions block (duplicate type,
            --  bad length, or mutate payload of a random extension)
            if Len > 60 and then Buf (43) <= 32 then
               declare
                  Off : N32 := 44 + N32 (Buf (43));
               begin
                  if Is_CH then
                     if Off + 2 < Len then
                        Off := Off + 2 + (N32 (Buf (Off)) * 256 + N32 (Buf (Off + 1)));
                     end if;
                     if Off < Len then
                        Off := Off + 1 + N32 (Buf (Off));
                     end if;
                  else
                     Off := Off + 3;  --  cipher(2) + comp(1)
                  end if;
                  if Off + 6 < Len then
                     --  Off points to extensions_len (2); first ext at Off + 2
                     declare
                        Ext_P : constant N32 := Off + 2;
                        Ext_L : constant N32 := N32 (Buf (Ext_P + 2)) * 256 + N32 (Buf (Ext_P + 3));
                        Next_P : constant N32 := Ext_P + 4 + Ext_L;
                     begin
                        if Next_P + 4 <= Len and then Rand_Range (0, 1) = 0 then
                           --  Duplicate extension type!
                           Buf (Next_P)     := Buf (Ext_P);
                           Buf (Next_P + 1) := Buf (Ext_P + 1);
                        elsif Ext_P + 4 < Len then
                           --  Corrupt first extension's payload or length
                           Buf (Ext_P + 3) := Buf (Ext_P + 3) xor 16#03#;
                        end if;
                     end;
                  end if;
               end;
            end if;
         when 19 =>
            --  Append an unknown or forbidden extension cleanly into extensions block
            if Len > 50 and then Len + 8 <= N32 (Buf'Length) and then Buf (43) <= 32 then
               declare
                  Off : N32 := 44 + N32 (Buf (43));
                  Forbidden_Exts : constant array (0 .. 4) of Unsigned_16 :=
                    (16#0000#, 16#000D#, 16#000B#, 16#0010#, 16#9999#);
                  E_Id : constant Unsigned_16 := Forbidden_Exts (Rand_Range (0, 4));
               begin
                  if Is_CH then
                     if Off + 2 < Len then
                        Off := Off + 2 + (N32 (Buf (Off)) * 256 + N32 (Buf (Off + 1)));
                     end if;
                     if Off < Len then
                        Off := Off + 1 + N32 (Buf (Off));
                     end if;
                  else
                     Off := Off + 3;
                  end if;
                  if Off + 2 <= Len then
                     declare
                        Old_EL : constant N32 := N32 (Buf (Off)) * 256 + N32 (Buf (Off + 1));
                        End_P  : constant N32 := Off + 2 + Old_EL;
                     begin
                        if End_P = Len then
                           --  Append 4-byte ext header + 2-byte body
                           Buf (Len)     := Byte (Shift_Right (E_Id, 8) and 16#FF#);
                           Buf (Len + 1) := Byte (E_Id and 16#FF#);
                           Buf (Len + 2) := 16#00#;
                           Buf (Len + 3) := 16#02#;
                           Buf (Len + 4) := 16#00#;
                           Buf (Len + 5) := 16#00#;
                           declare
                              New_EL : constant N32 := Old_EL + 6;
                           begin
                              Buf (Off)     := Byte ((New_EL / 256) mod 256);
                              Buf (Off + 1) := Byte (New_EL mod 256);
                           end;
                           Recompute_Lengths (Len + 6);
                        end if;
                     end;
                  end if;
               end;
            end if;
         when 20 =>
            --  Zero out key_share / random / slice of 32 bytes (e.g. all-zero X25519!)
            if Len > 45 then
               declare
                  P : constant N32 := N32 (Rand_Range (11, Natural (Len - 32)));
               begin
                  for I in N32 range 0 .. 31 loop
                     Buf (P + I) := 0;
                  end loop;
               end;
            end if;
         when 21 =>
            --  Mutate handshake message type (offset 5)
            declare
               HTs : constant array (0 .. 6) of Byte :=
                 (0, 1, 2, 4, 8, 11, 20);
            begin
               Buf (5) := HTs (Rand_Range (0, 6));
            end;
         when 22 =>
            --  Strip ALL extensions cleanly from CH or SH
            if Len > 50 and then Buf (43) <= 32 then
               declare
                  Off : N32 := 44 + N32 (Buf (43));
               begin
                  if Is_CH then
                     if Off + 2 < Len then
                        Off := Off + 2 + (N32 (Buf (Off)) * 256 + N32 (Buf (Off + 1)));
                     end if;
                     if Off < Len then
                        Off := Off + 1 + N32 (Buf (Off));
                     end if;
                  else
                     Off := Off + 3;
                  end if;
                  if Off < Len then
                     Recompute_Lengths (Off);
                  end if;
               end;
            end if;
         when 23 =>
            --  Set extensions_length = 0 (empty extensions list)
            if Len > 50 and then Buf (43) <= 32 then
               declare
                  Off : N32 := 44 + N32 (Buf (43));
               begin
                  if Is_CH then
                     if Off + 2 < Len then
                        Off := Off + 2 + (N32 (Buf (Off)) * 256 + N32 (Buf (Off + 1)));
                     end if;
                     if Off < Len then
                        Off := Off + 1 + N32 (Buf (Off));
                     end if;
                  else
                     Off := Off + 3;
                  end if;
                  if Off + 2 <= Len then
                     Buf (Off)     := 0;
                     Buf (Off + 1) := 0;
                     Recompute_Lengths (Off + 2);
                  end if;
               end;
            end if;
         when 24 =>
            --  Duplicate the entire record back-to-back (2 identical CHs/SHs)
            if Len * 2 <= N32 (Buf'Length) then
               for I in N32 range 0 .. Len - 1 loop
                  Buf (Len + I) := Buf (I);
               end loop;
               Len := Len * 2;
            end if;
         when others =>
            --  Pure havoc: mutate 1..6 random bytes + optional HS length tamper
            for K in 1 .. Rand_Range (1, 6) loop
               declare
                  Pos : constant N32 := N32 (Rand_Range (0, Natural (Len - 1)));
               begin
                  Buf (Pos) := Buf (Pos) xor Byte (Rand_Range (1, 255));
               end;
            end loop;
            if HS_Len > 0 and then Rand_Range (0, 2) = 0 then
               Buf (8) := Buf (8) xor 16#01#;
            end if;
      end case;
   end Mutate_TLS_Flight;

   ----------------------------------------------------------------------------
   --  MODE 1: Server-Side ClientHello Differential Fuzzer
   ----------------------------------------------------------------------------
   procedure Run_Mode_1 (Iterations : Natural) is
      type Seed_Buf is record
         Data : Byte_Seq (0 .. 4095) := (others => 0);
         Len  : N32 := 0;
      end record;
      Seeds : array (1 .. 6) of Seed_Buf;
      Seed_Count : Natural := 0;

      procedure Capture_SPARK_CH (Ver : Version_Policy; PQ : Boolean) is
         C_Cfg : Config;
         Cli   : Client_Session;
         Act   : Action;
         Out_B : Byte_Seq (0 .. 4095);
         Out_N : N32;
      begin
         C_Cfg.Versions := Ver;
         C_Cfg.Algorithms := Non_FIPS;
         C_Cfg.Skip_Verify := True;
         C_Cfg.Offer_Post_Quantum := PQ;
         C_Cfg.Server_Name := To_Name ("localhost");
         C_Cfg.Get_Time := Valid_Now'Unrestricted_Access;
         Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
         SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
         Drain_All (Cli, Out_B, Out_N);
         Drop (Cli, Test_Pool.Handshakes);
         if Out_N > 0 and then Out_N <= 4096 then
            Seed_Count := Seed_Count + 1;
            Seeds (Seed_Count).Data (0 .. Out_N - 1) := Out_B (0 .. Out_N - 1);
            Seeds (Seed_Count).Len := Out_N;
         end if;
      end Capture_SPARK_CH;

      procedure Capture_BSSL_CH (Min_V, Max_V : Unsigned_16; PQ : int) is
         Empty_C : constant char_array := To_C ("");
         SNI_C   : constant char_array := To_C ("localhost");
         P       : constant Peer_Handle := Peer_New
           (0, Min_V, Max_V, Empty_C, Empty_C, Empty_C, 0, PQ, SNI_C, System.Null_Address, 0, 0);
         Err_V   : aliased Unsigned_32 := 0;
         Al_V    : aliased int := -1;
         RC      : int;
         Out_B   : Byte_Seq (0 .. 4095) := (others => 0);
         N       : size_t;
      begin
         if P /= Null_Peer then
            RC := Peer_Step_Handshake (P, Err_V'Access, Al_V'Access);
            pragma Unreferenced (RC);
            N := Peer_Drain (P, Out_B (0)'Address, 4096);
            Peer_Free (P);
            if N > 0 and then N <= 4096 then
               Seed_Count := Seed_Count + 1;
               Seeds (Seed_Count).Data (0 .. N32 (N) - 1) := Out_B (0 .. N32 (N) - 1);
               Seeds (Seed_Count).Len := N32 (N);
            end if;
         end if;
      end Capture_BSSL_CH;

      Cert_C : constant char_array := To_C (P256_Cert);
      Key_C  : constant char_array := To_C (P256_Key);

      Both_Accept      : Natural := 0;
      Both_Reject      : Natural := 0;
      Both_Need        : Natural := 0;
      Div_SPARK_Acc    : Natural := 0;  --  SPARK accepted, BoringSSL rejected
      Div_BSSL_Acc     : Natural := 0;  --  BoringSSL accepted, SPARK rejected
      Div_Need_State   : Natural := 0;  --  One Need_Input, other decided
      Exceptions_Hit   : Natural := 0;
      Unscrubbed_Errs  : Natural := 0;

      --  Track first few examples of each divergence class
      Logged_SA : Natural := 0;
      Logged_BA : Natural := 0;
   begin
      Put_Line ("=== Mode 1: Server-Side ClientHello Differential Fuzzer ("
                & Iterations'Image & " iterations) ===");

      Capture_SPARK_CH (TLS_1_3_Only, False);
      Capture_SPARK_CH (TLS_1_3_Only, True);
      Capture_SPARK_CH (TLS_1_2_Only, False);
      Capture_BSSL_CH (TLS_1_3_Wire, TLS_1_3_Wire, 0);
      Capture_BSSL_CH (TLS_1_3_Wire, TLS_1_3_Wire, 1);
      Capture_BSSL_CH (TLS_1_2_Wire, TLS_1_2_Wire, 0);

      for Iter in 1 .. Iterations loop
         declare
            S_Idx : constant Natural := Rand_Range (1, Seed_Count);
            Work  : Byte_Seq (0 .. 8191) := (others => 0);
            W_Len : N32 := Seeds (S_Idx).Len;
            Op    : constant Natural := Rand_Range (0, 25);
            --  1..2 chained mutations
            Rounds : constant Natural := (if Iter <= 26 then 1 else Rand_Range (1, 2));

            --  SPARKTLS Server
            S_Cfg   : Config;
            Srv     : Server_Session;
            Act     : Action;
            S_Out   : Byte_Seq (0 .. 8191);
            S_Out_N : N32;
            S_Verdict : Natural := 2;  --  0=Reject, 1=Accept, 2=Need_Input

            --  BoringSSL Server
            B_Alert  : aliased int := -1;
            B_Ver    : aliased Unsigned_16 := 0;
            B_HRR    : aliased int := 0;
            B_Status : int;
         begin
            Work (0 .. W_Len - 1) := Seeds (S_Idx).Data (0 .. W_Len - 1);
            if Iter > 6 then
               --  First 6 iterations test unmutated baseline seeds!
               for R in 1 .. Rounds loop
                  Mutate_TLS_Flight (Work, W_Len, (if R = 1 then Op else Rand_Range (0, 25)), True);
               end loop;
            end if;

            --  1. Run SPARKTLS Server (under -gnata!, Non_FIPS to match BoringSSL's X25519/ChaCha20)
            S_Cfg.Versions := Allow_Both;
            S_Cfg.Algorithms := Non_FIPS;
            S_Cfg.Local := G_P256_Id.all'Unchecked_Access;
            S_Cfg.Offer_Post_Quantum := True;
            S_Cfg.Get_Time := Valid_Now'Unrestricted_Access;
            Srv := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);

            begin
               if W_Len > 0 then
                  Feed_All (Srv, Work (0 .. W_Len - 1));
               end if;
               for Step in 1 .. 16 loop
                  SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
                  if Act = Has_Output then
                     Drain_All (Srv, S_Out, S_Out_N);
                     if S_Out_N >= 6 and then S_Out (0) = 16#16# and then S_Out (5) = 16#02# then
                        S_Verdict := 1;
                     end if;
                  end if;
                  exit when Act in Need_Input | Error_Alert | Shutdown;
                  exit when State (Srv) in Error_State | Closed;
               end loop;
               if State (Srv) = Error_State then
                  S_Verdict := 0;
                  if not Secrets_Zeroed (Srv) then
                     Unscrubbed_Errs := Unscrubbed_Errs + 1;
                  end if;
               elsif S_Verdict /= 1 then
                  Drain_All (Srv, S_Out, S_Out_N);
                  if S_Out_N >= 6 and then S_Out (0) = 16#16# and then S_Out (5) = 16#02# then
                     S_Verdict := 1;
                  elsif State (Srv) = Error_State then
                     S_Verdict := 0;
                  else
                     S_Verdict := 2;
                  end if;
               end if;
            exception
               when E : others =>
                  Exceptions_Hit := Exceptions_Hit + 1;
                  Put_Line ("  [MODE1 EXCEPTION] iter=" & Iter'Image & " op=" & Op'Image
                            & " " & Ada.Exceptions.Exception_Information (E));
                  S_Verdict := 0;
            end;

            --  2. Run BoringSSL Server
            B_Status := Eval_Server_CH
              (TLS_1_2_Wire, TLS_1_3_Wire, Cert_C, Key_C, 1,
               Work (0)'Address, size_t (W_Len),
               B_Alert'Access, B_Ver'Access, B_HRR'Access);

            --  3. Compare verdicts
            if S_Verdict = 1 and then B_Status = 1 then
               Both_Accept := Both_Accept + 1;
            elsif S_Verdict = 0 and then B_Status = 0 then
               Both_Reject := Both_Reject + 1;
            elsif S_Verdict = 2 and then B_Status = 2 then
               Both_Need := Both_Need + 1;
            elsif S_Verdict = 1 and then B_Status = 0 then
               Div_SPARK_Acc := Div_SPARK_Acc + 1;
               if Logged_SA < 15 then
                  Logged_SA := Logged_SA + 1;
                  Put_Line ("  [M1 DIV SPARK=ACC BSSL=REJ] iter=" & Iter'Image
                            & " seed=" & S_Idx'Image & " op=" & Op'Image
                            & " bssl_alert=" & B_Alert'Image
                            & " len=" & W_Len'Image);
                  --  Print diff offsets vs original seed
                  declare
                     Diff_Cnt : Natural := 0;
                     Min_L    : constant N32 := N32'Min (W_Len, Seeds (S_Idx).Len);
                  begin
                     Put ("    diffs (off:orig->mut):");
                     for K in N32 range 0 .. Min_L - 1 loop
                        if Work (K) /= Seeds (S_Idx).Data (K) then
                           Diff_Cnt := Diff_Cnt + 1;
                           if Diff_Cnt <= 12 then
                              Put (" " & K'Image & ":"
                                   & Hex_Of (Seeds (S_Idx).Data (K .. K), 1)
                                   & "->" & Hex_Of (Work (K .. K), 1));
                           end if;
                        end if;
                     end loop;
                     Put_Line (" (orig_len=" & Seeds (S_Idx).Len'Image
                               & " mut_len=" & W_Len'Image & " total_diffs=" & Diff_Cnt'Image
                               & " spark_st=" & Connection_State'Pos (State (Srv))'Image & ")");
                     Put_Line ("    full_mut=" & Hex_Of (Work (0 .. W_Len - 1), N32'Min (W_Len, 240)));
                  end;
               end if;
            elsif S_Verdict = 0 and then B_Status = 1 then
               Div_BSSL_Acc := Div_BSSL_Acc + 1;
               if Logged_BA < 15 then
                  Logged_BA := Logged_BA + 1;
                  Put_Line ("  [M1 DIV SPARK=REJ BSSL=ACC] iter=" & Iter'Image
                            & " seed=" & S_Idx'Image & " op=" & Op'Image
                            & " spark_err=" & Error_Code'Pos (Last_Error (Srv))'Image
                            & " bssl_ver=" & B_Ver'Image & " hrr=" & B_HRR'Image
                            & " len=" & W_Len'Image
                            & " hex=" & Hex_Of (Work (0 .. W_Len - 1), 32));
               end if;
            else
               Div_Need_State := Div_Need_State + 1;
            end if;

            Drop (Srv, Test_Pool.Handshakes);
         end;
      end loop;

      Put_Line ("  Mode 1 Summary: both_acc=" & Both_Accept'Image
                & " both_rej=" & Both_Reject'Image
                & " both_need=" & Both_Need'Image
                & " div_spark_acc=" & Div_SPARK_Acc'Image
                & " div_bssl_acc=" & Div_BSSL_Acc'Image
                & " div_need=" & Div_Need_State'Image
                & " exc=" & Exceptions_Hit'Image
                & " unscrubbed=" & Unscrubbed_Errs'Image);
      Check ("Mode 1: zero -gnata contract exceptions on server ClientHello fuzz",
             Exceptions_Hit = 0);
      Check ("Mode 1: 100% Error_State secret scrubbing on all rejected CHs",
             Unscrubbed_Errs = 0);
   end Run_Mode_1;
   pragma No_Inline (Run_Mode_1);

   ----------------------------------------------------------------------------
   --  MODE 2: Client-Side ServerHello / HRR / TLS 1.2 Flight Differential Fuzzer
   ----------------------------------------------------------------------------
   procedure Run_Mode_2 (Iterations : Natural) is
      Cert_C  : constant char_array := To_C (P256_Cert);
      Key_C   : constant char_array := To_C (P256_Key);
      Empty_C : constant char_array := To_C ("");
      SNI_C   : constant char_array := To_C ("localhost");

      Both_Accept     : Natural := 0;
      Both_Reject     : Natural := 0;
      Both_Need       : Natural := 0;
      Div_SPARK_Acc   : Natural := 0;
      Div_SPARK_13    : Natural := 0;
      Div_BSSL_Acc    : Natural := 0;
      Div_Need_State  : Natural := 0;
      Exceptions_Hit  : Natural := 0;
      Unscrubbed_Errs : Natural := 0;
      Logged_SA       : Natural := 0;
      Logged_BA       : Natural := 0;
   begin
      Put_Line ("=== Mode 2: Client-Side ServerHello / TLS 1.2 Differential Fuzzer ("
                & Iterations'Image & " iterations) ===");

      for Iter in 1 .. Iterations loop
         declare
            Use_TLS12 : constant Boolean := (Iter mod 3 = 0);
            Op        : constant Natural := Rand_Range (0, 25);
            Saved_RNG : constant Unsigned_64 := Next_U64;

            --  SPARKTLS Client + matching BoringSSL Server to produce clean SH
            C_Cfg     : Config;
            Cli       : Client_Session;
            Act       : Action;
            S_CH      : Byte_Seq (0 .. 4095) := (others => 0);
            S_CH_N    : N32;
            S_SH      : Byte_Seq (0 .. 8191) := (others => 0);
            S_SH_N    : N32 := 0;
            S_Verdict : Natural := 2;

            --  BoringSSL Client + matching BoringSSL Server to produce clean SH
            B_Cli     : Peer_Handle := Null_Peer;
            B_Srv1    : Peer_Handle := Null_Peer;
            B_Srv2    : Peer_Handle := Null_Peer;
            B_CH      : Byte_Seq (0 .. 4095) := (others => 0);
            B_CH_N    : size_t;
            B_SH      : Byte_Seq (0 .. 8191) := (others => 0);
            B_SH_N    : N32 := 0;
            B_Verdict : Natural := 2;
            Err_V     : aliased Unsigned_32 := 0;
            Al_V      : aliased int := -1;
            RC        : int;
            Min_V     : constant Unsigned_16 :=
              (if Use_TLS12 then TLS_1_2_Wire else TLS_1_3_Wire);
            Max_V     : constant Unsigned_16 :=
              (if Use_TLS12 then TLS_1_2_Wire else TLS_1_3_Wire);
            Rec_End   : N32;
         begin
            --  Setup SPARKTLS Client and get its ClientHello
            C_Cfg.Versions := (if Use_TLS12 then TLS_1_2_Only else Allow_Both);
            C_Cfg.Algorithms := Non_FIPS;
            C_Cfg.Skip_Verify := True;
            C_Cfg.Offer_Post_Quantum := False;
            C_Cfg.Server_Name := To_Name ("localhost");
            C_Cfg.Get_Time := Valid_Now'Unrestricted_Access;
            Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
            SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
            Drain_All (Cli, S_CH, S_CH_N);
            --  Advance once more so Client moves Client_Hello_Sent -> Wait_Server_Hello
            SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);

            --  Get matching clean ServerHello from BoringSSL Server for SPARKTLS Client
            B_Srv1 := Peer_New (1, Min_V, Max_V, Cert_C, Key_C, Empty_C, 0, 0, Empty_C,
                                System.Null_Address, 0, 0);
            RC := Peer_Feed (B_Srv1, S_CH (0)'Address, size_t (S_CH_N));
            RC := Peer_Step_Handshake (B_Srv1, Err_V'Access, Al_V'Access);
            S_SH_N := N32 (Peer_Drain (B_Srv1, S_SH (0)'Address, 8192));
            Peer_Free (B_Srv1);

            --  Keep ONLY the first record (ServerHello) so mutations target SH cleanly
            if S_SH_N >= 5 then
               Rec_End := 5 + N32 (S_SH (3)) * 256 + N32 (S_SH (4));
               if Rec_End <= S_SH_N then
                  S_SH_N := Rec_End;
               end if;
            end if;

            --  Setup BoringSSL Client and get matching clean ServerHello
            B_Cli := Peer_New (0, (if Use_TLS12 then TLS_1_2_Wire else TLS_1_2_Wire),
                               Max_V, Empty_C, Empty_C, Empty_C, 0, 0, SNI_C,
                               System.Null_Address, 0, 0);
            RC := Peer_Step_Handshake (B_Cli, Err_V'Access, Al_V'Access);
            B_CH_N := Peer_Drain (B_Cli, B_CH (0)'Address, 4096);

            B_Srv2 := Peer_New (1, Min_V, Max_V, Cert_C, Key_C, Empty_C, 0, 0, Empty_C,
                                System.Null_Address, 0, 0);
            RC := Peer_Feed (B_Srv2, B_CH (0)'Address, B_CH_N);
            RC := Peer_Step_Handshake (B_Srv2, Err_V'Access, Al_V'Access);
            B_SH_N := N32 (Peer_Drain (B_Srv2, B_SH (0)'Address, 8192));
            Peer_Free (B_Srv2);

            if B_SH_N >= 5 then
               Rec_End := 5 + N32 (B_SH (3)) * 256 + N32 (B_SH (4));
               if Rec_End <= B_SH_N then
                  B_SH_N := Rec_End;
               end if;
            end if;

            --  Apply the EXACT SAME deterministic mutation to both ServerHellos!
            if Iter > 6 then
               RNG := Saved_RNG;
               Mutate_TLS_Flight (S_SH, S_SH_N, Op, Is_CH => False);
               RNG := Saved_RNG;
               Mutate_TLS_Flight (B_SH, B_SH_N, Op, Is_CH => False);
            end if;

            --  Feed mutated SH to SPARKTLS Client (under -gnata!)
            begin
               if S_SH_N > 0 then
                  Feed_All (Cli, S_SH (0 .. S_SH_N - 1));
               end if;
               for Step in 1 .. 8 loop
                  SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
                  exit when Act in Need_Input | Error_Alert | Shutdown;
                  exit when State (Cli) in Error_State | Closed;
               end loop;
               if State (Cli) = Error_State then
                  S_Verdict := 0;
                  if not Secrets_Zeroed (Cli) then
                     Unscrubbed_Errs := Unscrubbed_Errs + 1;
                  end if;
               elsif State (Cli) /= Wait_Server_Hello then
                  S_Verdict := 1;  --  Accepted SH and advanced state!
               else
                  S_Verdict := 2;  --  Still waiting for complete SH
               end if;
            exception
               when E : others =>
                  Exceptions_Hit := Exceptions_Hit + 1;
                  Put_Line ("  [MODE2 EXCEPTION] iter=" & Iter'Image & " op=" & Op'Image
                            & " " & Ada.Exceptions.Exception_Information (E));
                  S_Verdict := 0;
            end;

            --  Feed identically mutated SH to BoringSSL Client
            if B_SH_N > 0 then
               RC := Peer_Feed (B_Cli, B_SH (0)'Address, size_t (B_SH_N));
            end if;
            RC := Peer_Step_Handshake (B_Cli, Err_V'Access, Al_V'Access);
            if RC = -1 then
               B_Verdict := 0;
            elsif RC = 1 or else Peer_Has_Cipher (B_Cli) = 1 then
               B_Verdict := 1;
            else
               B_Verdict := 2;
            end if;

            if Iter <= 3 then
               Put_Line ("  [M2 diag] iter=" & Iter'Image & " tls12=" & Use_TLS12'Image
                         & " S_SH_N=" & S_SH_N'Image & " B_SH_N=" & B_SH_N'Image
                         & " S_V=" & S_Verdict'Image & " B_V=" & B_Verdict'Image
                         & " CliSt=" & Connection_State'Pos (State (Cli))'Image
                         & " B_RC=" & RC'Image & " B_HasC=" & Peer_Has_Cipher (B_Cli)'Image
                         & " B_Al=" & Al_V'Image);
            end if;
            if S_Verdict = 1 and then B_Verdict = 1 then
               Both_Accept := Both_Accept + 1;
            elsif S_Verdict = 0 and then B_Verdict = 0 then
               Both_Reject := Both_Reject + 1;
            elsif S_Verdict = 2 and then B_Verdict = 2 then
               Both_Need := Both_Need + 1;
            elsif S_Verdict = 1 and then B_Verdict = 0 then
               Div_SPARK_Acc := Div_SPARK_Acc + 1;
               if not Use_TLS12 then
                  Div_SPARK_13 := Div_SPARK_13 + 1;
               end if;
               if Logged_SA < 15 or else (not Use_TLS12 and then Div_SPARK_13 <= 15) then
                  Logged_SA := Logged_SA + 1;
                  Put_Line ("  [M2 DIV SPARK=ACC BSSL=REJ] iter=" & Iter'Image
                            & " tls12=" & Use_TLS12'Image & " op=" & Op'Image
                            & " spark_st=" & Connection_State'Pos (State (Cli))'Image
                            & " bssl_alert=" & Al_V'Image
                            & " hex=" & Hex_Of (S_SH (0 .. S_SH_N - 1), 24));
               end if;
            elsif S_Verdict = 0 and then B_Verdict = 1 then
               Div_BSSL_Acc := Div_BSSL_Acc + 1;
               if Logged_BA < 15 then
                  Logged_BA := Logged_BA + 1;
                  Put_Line ("  [M2 DIV SPARK=REJ BSSL=ACC] iter=" & Iter'Image
                            & " tls12=" & Use_TLS12'Image & " op=" & Op'Image
                            & " spark_err=" & Error_Code'Pos (Last_Error (Cli))'Image
                            & " hex=" & Hex_Of (S_SH (0 .. S_SH_N - 1), 24));
               end if;
            else
               Div_Need_State := Div_Need_State + 1;
            end if;

            Peer_Free (B_Cli);
            Drop (Cli, Test_Pool.Handshakes);
         end;
      end loop;

      Put_Line ("  Mode 2 Summary: both_acc=" & Both_Accept'Image
                & " both_rej=" & Both_Reject'Image
                & " both_need=" & Both_Need'Image
                & " div_spark_acc=" & Div_SPARK_Acc'Image
                & " (tls13=" & Div_SPARK_13'Image & ")"
                & " div_bssl_acc=" & Div_BSSL_Acc'Image
                & " div_need=" & Div_Need_State'Image
                & " exc=" & Exceptions_Hit'Image
                & " unscrubbed=" & Unscrubbed_Errs'Image);
      Check ("Mode 2: zero -gnata contract exceptions on client ServerHello fuzz",
             Exceptions_Hit = 0);
      Check ("Mode 2: zero TLS 1.3 SPARK=ACC / BSSL=REJ divergences",
             Div_SPARK_13 = 0);
      Check ("Mode 2: 100% Error_State secret scrubbing on all rejected SHs",
             Unscrubbed_Errs = 0);
   end Run_Mode_2;
   pragma No_Inline (Run_Mode_2);

   ----------------------------------------------------------------------------
   --  MODE 3: Authenticated Post-Encryption Handshake & Record-Layer Mutator
   ----------------------------------------------------------------------------
   procedure Run_Mode_3 (Iterations : Natural) is
      Exceptions_Hit  : Natural := 0;
      Unscrubbed_Errs : Natural := 0;
      Total_Rejected  : Natural := 0;
      Total_Accepted  : Natural := 0;
      Bad_Accept      : Natural := 0;
   begin
      Put_Line ("=== Mode 3: Authenticated Post-Encryption Record/HS Mutator ("
                & Iterations'Image & " iterations) ===");

      for Iter in 1 .. Iterations loop
         declare
            Cli     : Client_Session;
            Srv     : Server_Session;
            Keys    : Traffic_Keys;
            Rec     : Byte_Seq (0 .. 2047) := (others => 0);
            Rec_Len : N32 := 0;
            Rec2    : Byte_Seq (0 .. 2047) := (others => 0);
            Rec2_Len : N32 := 0;
            Has_Rec2 : Boolean := False;
            Chunk_Sz : N32 := 65535;
            Act     : Action;
            Kind    : constant Natural := Iter mod 16;
            Suite_I : constant Supported_Suite :=
              (case Iter mod 3 is
                 when 0 => Suite_AES_128_GCM_SHA256,
                 when 1 => Suite_AES_256_GCM_SHA384,
                 when others => Suite_CHACHA20_POLY1305_SHA256);
            Payload : Byte_Seq (0 .. 511) := (others => 0);
            P_Len   : N32 := 0;
            Inner   : Byte := 16#16#;
            Must_Reject : Boolean := True;
            Target_Server : constant Boolean := ((Iter / 16) mod 2 = 1);
         begin
            if Target_Server then
               TS.Install_Test_Traffic (Srv, Suite_I);
               Keys := TS.Client_Keys (Srv);
            else
               TS.Install_Test_Traffic (Cli, Suite_I);
               Keys := TS.Server_Keys (Cli);
            end if;

            case Kind is
               when 0 =>
                  --  Invalid inner content type: 0 (all-zero inner plaintext,
                  --  RFC 8446 5.4) or invalid types 1, 0x14, 0x18, 0xFF.
                  declare
                     Bad_CT : constant array (0 .. 4) of Byte := (0, 1, 16#14#, 16#18#, 16#FF#);
                  begin
                     Inner := Bad_CT (Rand_Range (0, 4));
                     P_Len := N32 (Rand_Range (1, 32));
                     if Inner = 0 then
                        for I in N32 range 0 .. P_Len - 1 loop Payload (I) := 0; end loop;
                     else
                        for I in N32 range 0 .. P_Len - 1 loop Payload (I) := Rand_Byte; end loop;
                     end if;
                  end;
               when 1 =>
                  --  Malformed / coalesced / truncated alert record
                  Inner := 16#15#;
                  P_Len := N32 (Rand_Range (1, 6));
                  if P_Len = 2 then P_Len := 3; end if;
                  for I in N32 range 0 .. P_Len - 1 loop Payload (I) := Rand_Byte; end loop;
               when 2 =>
                  --  KeyUpdate with invalid request_update byte (2..255) or wrong length
                  Inner := 16#16#;
                  if Rand_Range (0, 1) = 0 then
                     Payload (0 .. 4) := (16#18#, 16#00#, 16#00#, 16#01#, Byte (Rand_Range (2, 255)));
                     P_Len := 5;
                  else
                     Payload (0 .. 5) := (16#18#, 16#00#, 16#00#, 16#02#, 16#00#, 16#00#);
                     P_Len := 6;
                  end if;
               when 3 =>
                  --  KeyUpdate NOT at record boundary (coalesced trailing byte)
                  Inner := 16#16#;
                  Payload (0 .. 5) := (16#18#, 16#00#, 16#00#, 16#01#, 16#00#, 16#18#);
                  P_Len := 6;
               when 4 =>
                  --  Forbidden post-handshake message types (CH/SH/EE/Cert/CV/Fin)
                  declare
                     Bad_HS : constant array (0 .. 5) of Byte := (1, 2, 8, 11, 15, 20);
                  begin
                     Inner := 16#16#;
                     Payload (0 .. 7) := (Bad_HS (Rand_Range (0, 5)), 0, 0, 4, 1, 2, 3, 4);
                     P_Len := 8;
                  end;
               when 5 =>
                  --  Malformed NewSessionTicket (truncated / empty ticket / bad ext / trailing)
                  Inner := 16#16#;
                  if Target_Server then
                     --  NST from client to server is ALWAYS Unexpected_Message!
                     Payload (0 .. 17) :=
                       (4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 1, 0, 0, 1, 16#AA#, 0, 0);
                     P_Len := 18;
                  else
                     --  Truncated or zero-ticket NST to client
                     if Rand_Range (0, 1) = 0 then
                        Payload (0 .. 11) := (4, 0, 0, 8, 0, 0, 0, 60, 0, 0, 0, 1);
                        P_Len := 12;
                     else
                        --  ticket_len = 0 (RFC 8446 4.6.1 decode_error)
                        Payload (0 .. 16) :=
                          (4, 0, 0, 13, 0, 0, 0, 60, 0, 0, 0, 1, 0, 0, 0, 0, 0);
                        P_Len := 17;
                     end if;
                  end if;
               when 6 =>
                  --  Valid encrypted record with 1-bit ciphertext/tag tamper (Bad_Record_MAC)
                  Inner := 16#17#;
                  P_Len := N32 (Rand_Range (1, 64));
                  for I in N32 range 0 .. P_Len - 1 loop Payload (I) := Rand_Byte; end loop;
               when 7 =>
                  --  Valid encrypted record with outer record header version/type tamper
                  Inner := 16#17#;
                  P_Len := N32 (Rand_Range (1, 64));
                  for I in N32 range 0 .. P_Len - 1 loop Payload (I) := Rand_Byte; end loop;
               when 8 =>
                  --  Zero-length inner handshake message (RFC 8446 5.1 unexpected_message)
                  Inner := 16#16#;
                  P_Len := 0;
               when 9 =>
                  --  Random fuzz payload inside valid AEAD handshake record
                  Inner := 16#16#;
                  P_Len := N32 (Rand_Range (1, 128));
                  for I in N32 range 0 .. P_Len - 1 loop Payload (I) := Rand_Byte; end loop;
                  Must_Reject := False;
               when 10 =>
                  --  Interleaved AppData in the middle of a fragmented HS message
                  --  (RFC 8446 5.1: MUST reject with unexpected_message)
                  Inner := 16#16#;
                  Payload (0 .. 2) := (16#18#, 16#00#, 16#00#);  --  partial KeyUpdate header
                  P_Len := 3;
                  Has_Rec2 := True;
                  Build_Enc_13 (Keys, 16#16#, Payload (0 .. 2), Rec, Rec_Len);
                  Build_Enc_13 (Keys, 16#17#, (0 => 16#41#, 1 => 16#42#), Rec2, Rec2_Len);
               when 11 =>
                  --  Interleaved non-terminating warning Alert (user_canceled=90)
                  --  in the middle of a fragmented HS message (RFC 8446 5.1 forbids!)
                  Inner := 16#16#;
                  Payload (0 .. 2) := (16#04#, 16#00#, 16#00#);  --  partial NST header
                  P_Len := 3;
                  Has_Rec2 := True;
                  Build_Enc_13 (Keys, 16#16#, Payload (0 .. 2), Rec, Rec_Len);
                  Build_Enc_13 (Keys, 16#15#, (0 => 1, 1 => 90), Rec2, Rec2_Len);
               when 12 =>
                  --  Coalesced KeyUpdate + trailing NST in same record (RFC 8446 5.1:
                  --  KeyUpdate MUST be the last message in its record!)
                  Inner := 16#16#;
                  Payload (0 .. 22) :=
                    (16#18#, 0, 0, 1, 0,
                     4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 1, 0, 0, 1, 16#AA#, 0, 0);
                  P_Len := 23;
               when 13 =>
                  --  Valid KeyUpdate followed by stale-key AppData (must fail Bad_Record_MAC!)
                  Inner := 16#16#;
                  Payload (0 .. 4) := (16#18#, 0, 0, 1, 0);
                  P_Len := 5;
                  Has_Rec2 := True;
                  --  Build Rec2 under OLD Keys (seq 1) before KeyUpdate rotates reader key!
                  Build_Enc_13 (Keys, 16#16#, Payload (0 .. 4), Rec, Rec_Len);
                  Build_Enc_13 (Keys, 16#17#, (0 => 16#58#, 1 => 16#59#), Rec2, Rec2_Len);
               when 14 =>
                  --  Invalid / unknown alert level (0, 3, 255) or fatal alert
                  Inner := 16#15#;
                  Payload (0) := (case Rand_Range (0, 3) is
                                    when 0 => 0,
                                    when 1 => 3,
                                    when 2 => 255,
                                    when others => 2);
                  Payload (1) := Byte (Rand_Range (1, 120));
                  P_Len := 2;
               when others =>
                  --  1-byte TCP chunked malformed handshake record (fragmentation stress)
                  Chunk_Sz := 1;
                  Inner := 16#16#;
                  Payload (0 .. 5) := (16#18#, 0, 0, 1, Byte (Rand_Range (2, 255)), 0);
                  P_Len := 6;
            end case;

            if not Has_Rec2 then
               if P_Len > 0 then
                  Build_Enc_13 (Keys, Inner, Payload (0 .. P_Len - 1), Rec, Rec_Len);
               else
                  declare
                     Empty : constant Byte_Seq (1 .. 0) := (others => 0);
                  begin
                     Build_Enc_13 (Keys, Inner, Empty, Rec, Rec_Len);
                  end;
               end if;
            end if;

            if Kind = 6 and then Rec_Len > 6 then
               --  Flip 1 bit in ciphertext/tag
               declare
                  Pos : constant N32 := N32 (Rand_Range (5, Natural (Rec_Len - 1)));
               begin
                  Rec (Pos) := Rec (Pos) xor 16#01#;
               end;
            elsif Kind = 7 and then Rec_Len > 6 then
               --  Tamper outer header byte (type or version)
               Rec (N32 (Rand_Range (0, 2))) := Rec (0) xor 16#02#;
            end if;

            begin
               if Target_Server then
                  Feed_Chunked (Srv, Rec (0 .. Rec_Len - 1), Chunk_Sz);
                  if Has_Rec2 and then Rec2_Len > 0 then
                     Feed_Chunked (Srv, Rec2 (0 .. Rec2_Len - 1), Chunk_Sz);
                  end if;
                  for Step in 1 .. 6 loop
                     SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
                     exit when Act in Need_Input | Error_Alert | Shutdown;
                     exit when State (Srv) in Error_State | Closed;
                  end loop;
                  if State (Srv) = Error_State then
                     Total_Rejected := Total_Rejected + 1;
                     if not Secrets_Zeroed (Srv) or else Has_Plaintext (Srv) then
                        Unscrubbed_Errs := Unscrubbed_Errs + 1;
                     end if;
                  else
                     Total_Accepted := Total_Accepted + 1;
                     if Must_Reject then
                        Bad_Accept := Bad_Accept + 1;
                        Put_Line ("  [M3 BAD ACCEPT SRV] iter=" & Iter'Image & " kind=" & Kind'Image
                                  & " inner=" & Inner'Image & " st=" & Connection_State'Pos (State (Srv))'Image);
                     end if;
                  end if;
               else
                  Feed_Chunked (Cli, Rec (0 .. Rec_Len - 1), Chunk_Sz);
                  if Has_Rec2 and then Rec2_Len > 0 then
                     Feed_Chunked (Cli, Rec2 (0 .. Rec2_Len - 1), Chunk_Sz);
                  end if;
                  for Step in 1 .. 6 loop
                     SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
                     exit when Act in Need_Input | Error_Alert | Shutdown;
                     exit when State (Cli) in Error_State | Closed;
                  end loop;
                  if State (Cli) = Error_State then
                     Total_Rejected := Total_Rejected + 1;
                     if not Secrets_Zeroed (Cli) or else Has_Plaintext (Cli) then
                        Unscrubbed_Errs := Unscrubbed_Errs + 1;
                     end if;
                  else
                     Total_Accepted := Total_Accepted + 1;
                     if Must_Reject then
                        Bad_Accept := Bad_Accept + 1;
                        Put_Line ("  [M3 BAD ACCEPT CLI] iter=" & Iter'Image & " kind=" & Kind'Image
                                  & " inner=" & Inner'Image & " st=" & Connection_State'Pos (State (Cli))'Image);
                     end if;
                  end if;
               end if;
            exception
               when E : others =>
                  Exceptions_Hit := Exceptions_Hit + 1;
                  Put_Line ("  [MODE3 EXCEPTION] iter=" & Iter'Image & " kind=" & Kind'Image
                            & " " & Ada.Exceptions.Exception_Information (E));
            end;
         end;
      end loop;

      Put_Line ("  Mode 3 Summary: rejected=" & Total_Rejected'Image
                & " accepted=" & Total_Accepted'Image
                & " bad_accept=" & Bad_Accept'Image
                & " exc=" & Exceptions_Hit'Image
                & " unscrubbed=" & Unscrubbed_Errs'Image);
      Check ("Mode 3: zero -gnata exceptions on authenticated post-encryption mutator",
             Exceptions_Hit = 0);
      Check ("Mode 3: zero illegal accepts of malformed/forged encrypted records",
             Bad_Accept = 0);
      Check ("Mode 3: 100% Error_State key + App_Data scrubbing",
             Unscrubbed_Errs = 0);
   end Run_Mode_3;
   pragma No_Inline (Run_Mode_3);

   ----------------------------------------------------------------------------
   --  MODE 4: Bidirectional Live Interop, Resumption, KeyUpdate, mTLS, PQ,
   --          Randomized Chunking & Byte-for-Byte Exporter Parity
   ----------------------------------------------------------------------------
   procedure Run_Mode_4 is
      Empty_C : constant char_array := To_C ("");
      SNI_C   : constant char_array := To_C ("localhost");

      --  Verify RFC 5705 / RFC 8446 7.5 Exporter byte-for-byte parity
      procedure Check_Exporter_Parity
        (Label_Tag : String;
         S_Sess    : Session;
         B_Peer    : Peer_Handle)
      is
         Exp_Label   : constant String := "EXPORTER-sparktls-bssl-parity";
         Exp_Label_C : constant char_array := To_C (Exp_Label);
         Ctx_Bytes   : constant Byte_Seq (0 .. 15) :=
           (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16);
         Empty_Ctx   : constant Byte_Seq (1 .. 0) := (others => 0);
         S_Out1, B_Out1 : Byte_Seq (0 .. 31) := (others => 0);
         S_Out2, B_Out2 : Byte_Seq (0 .. 63) := (others => 0);
         S_OK1, S_OK2   : Boolean := False;
         B_RC1, B_RC2   : int;
      begin
         Export_Keying_Material (S_Sess, Exp_Label, Ctx_Bytes, True, S_Out1, S_OK1);
         B_RC1 := Peer_Export_Keying_Material
           (B_Peer, Exp_Label_C, size_t (Exp_Label'Length),
            Ctx_Bytes (0)'Address, 16, 1, B_Out1 (0)'Address, 32);

         Export_Keying_Material (S_Sess, Exp_Label, Empty_Ctx, False, S_Out2, S_OK2);
         B_RC2 := Peer_Export_Keying_Material
           (B_Peer, Exp_Label_C, size_t (Exp_Label'Length),
            System.Null_Address, 0, 0, B_Out2 (0)'Address, 64);

         Check (Label_Tag & " exporter parity (ctx+noctx)",
                S_OK1 and then B_RC1 = 1 and then S_Out1 = B_Out1
                and then S_OK2 and then B_RC2 = 1 and then S_Out2 = B_Out2);
      end Check_Exporter_Parity;

      --  SPARKTLS Client <-> BoringSSL Server
      procedure Run_SPARK_Cli_BSSL_Srv
        (Tag           : String;
         Ver           : Version_Policy;
         Min_V, Max_V  : Unsigned_16;
         Cert_File     : String;
         Key_File      : String;
         PQ            : Boolean;
         MTLS          : Boolean;
         Do_Key_Update : Boolean;
         Do_Resume     : Boolean;
         Max_Chunk     : N32)
      is
         Cert_C  : constant char_array := To_C (Cert_File);
         Key_C   : constant char_array := To_C (Key_File);
         CA_C    : constant char_array := To_C (if MTLS then P256_Cert else "");
         B_Srv   : Peer_Handle := Peer_New
           (1, Min_V, Max_V, Cert_C, Key_C, CA_C,
            (if MTLS then 1 else 0), (if PQ then 1 else 0),
            Empty_C, System.Null_Address, 0, 1);
         C_Cfg   : Config;
         Cli     : Client_Session;
         Act     : Action;
         C_Out, S_Out : Byte_Seq (0 .. 65535);
         C_N     : N32;
         S_N     : size_t;
         Err_V   : aliased Unsigned_32 := 0;
         Al_V    : aliased int := -1;
         B_RC    : int := 0;
         App_Msg : constant Byte_Seq (0 .. 31) := (others => 16#42#);
         App_Rep : constant Byte_Seq (0 .. 31) := (others => 16#7A#);
         Recv    : Byte_Seq (0 .. 63) := (others => 0);
         RN      : N32 := 0;
         BW      : N32 := 0;
         B_Read  : int := 0;
         Got_Msg : Boolean := False;
         Got_Rep : Boolean := False;
         Saved_T13 : Session_Ticket;
         Saved_T12 : Session_Ticket_12;
      begin
         C_Cfg.Versions := Ver;
         C_Cfg.Skip_Verify := False;
         C_Cfg.Verify_Mode := Mode_RFC5280;
         C_Cfg.Trust := G_Trust.all'Unchecked_Access;
         C_Cfg.Server_Name := To_Name ("localhost");
         C_Cfg.Offer_Post_Quantum := PQ;
         C_Cfg.Get_Time := Valid_Now'Unrestricted_Access;
         if MTLS then
            C_Cfg.Local := G_P256_Id.all'Unchecked_Access;
         end if;

         Cli := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);

         --  Handshake loop with randomized chunking
         for Round in 1 .. 40 loop
            for Step in 1 .. 16 loop
               SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
               exit when Act in Need_Input | Error_Alert | Shutdown;
               exit when State (Cli) in Connected | Error_State | Closed;
            end loop;
            Drain_All (Cli, C_Out, C_N);
            if C_N > 0 then
               B_RC := Peer_Feed (B_Srv, C_Out (0)'Address, size_t (C_N));
            end if;
            B_RC := Peer_Step_Handshake (B_Srv, Err_V'Access, Al_V'Access);
            S_N := Peer_Drain (B_Srv, S_Out (0)'Address, 65536);
            if S_N > 0 then
               Feed_Chunked (Cli, S_Out (0 .. N32 (S_N) - 1), Max_Chunk);
            end if;
            exit when State (Cli) = Connected and then B_RC = 1;
            exit when State (Cli) in Error_State | Closed or else B_RC = -1;
         end loop;

         if State (Cli) /= Connected or else B_RC /= 1 then
            declare
               EBuf : char_array (0 .. 255) := (others => nul);
            begin
               Err_String (Err_V, EBuf, 256);
               Put_Line ("    [S->B diag] CliSt=" & Connection_State'Pos (State (Cli))'Image
                         & " CliErr=" & Error_Code'Pos (Last_Error (Cli))'Image
                         & " B_RC=" & B_RC'Image & " B_Al=" & Al_V'Image
                         & " B_Err=" & To_Ada (EBuf));
            end;
         end if;
         Check (Tag & " handshake connected",
                State (Cli) = Connected and then B_RC = 1);
         if State (Cli) = Connected and then B_RC = 1 then
            Check_Exporter_Parity (Tag, Cli, B_Srv);

            --  Optional TLS 1.3 KeyUpdate from BOTH sides!
            if Do_Key_Update then
               Request_Key_Update (Cli);
               B_RC := Peer_Key_Update (B_Srv, 1);
            end if;

            --  Pump bidirectional records (handles KeyUpdate + NST + AppData)
            Write_Plaintext (Cli, App_Msg, BW);
            B_RC := Peer_Write (B_Srv, App_Rep (0)'Address, 32);
            for Pump in 1 .. 8 loop
               for Step in 1 .. 32 loop
                  SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
                  if Act = Plaintext_Ready or else Has_Plaintext (Cli) then
                     Read_Plaintext (Cli, Recv, RN);
                     if RN = 32 and then Recv (0 .. 31) = App_Rep then
                        Got_Rep := True;
                     end if;
                  end if;
                  exit when Act in Need_Input | Error_Alert | Shutdown;
               end loop;
               if BW = 0 then
                  Write_Plaintext (Cli, App_Msg, BW);
               end if;
               Drain_All (Cli, C_Out, C_N);
               if C_N > 0 then
                  B_RC := Peer_Feed (B_Srv, C_Out (0)'Address, size_t (C_N));
               end if;
               for RTry in 1 .. 4 loop
                  B_Read := Peer_Read (B_Srv, Recv (0)'Address, 64);
                  if B_Read = 32 and then Recv (0 .. 31) = App_Msg then
                     Got_Msg := True;
                  end if;
                  exit when B_Read <= 0;
               end loop;
               S_N := Peer_Drain (B_Srv, S_Out (0)'Address, 65536);
               if S_N > 0 then
                  Feed_Chunked (Cli, S_Out (0 .. N32 (S_N) - 1), Max_Chunk);
               end if;
               exit when Got_Msg and then Got_Rep;
            end loop;

            Check (Tag & " bidirectional app data", Got_Msg and then Got_Rep);

            --  Save ticket before clean close
            if Do_Resume then
               if Ver = TLS_1_3_Only and then SPARKTLS.Client.Has_Session_Ticket (Cli) then
                  Saved_T13 := SPARKTLS.Client.Get_Session_Ticket (Cli);
               elsif Ver = TLS_1_2_Only and then SPARKTLS.Client.Has_TLS12_Ticket (Cli) then
                  Saved_T12 := SPARKTLS.Client.Get_TLS12_Ticket (Cli);
               end if;
            end if;

            --  Clean bidirectional close_notify -> Closed
            SPARKTLS.Client.Close_Notify (Cli);
            Drain_All (Cli, C_Out, C_N);
            if C_N > 0 then
               B_RC := Peer_Feed (B_Srv, C_Out (0)'Address, size_t (C_N));
               B_Read := Peer_Read (B_Srv, Recv (0)'Address, 64);
               B_RC := Peer_Shutdown (B_Srv);
               S_N := Peer_Drain (B_Srv, S_Out (0)'Address, 65536);
               if S_N > 0 then
                  Feed_All (Cli, S_Out (0 .. N32 (S_N) - 1));
                  SPARKTLS.Client.Advance (Cli, Test_Pool.Handshakes, Act);
               end if;
            end if;
            Check (Tag & " clean close_notify -> Closed", State (Cli) = Closed);
         end if;
         Drop (Cli, Test_Pool.Handshakes);

         --  Second connection: Resumption against same BoringSSL SSL_CTX!
         if Do_Resume and then (Saved_T13.Valid or else Saved_T12.Valid) then
            declare
               B_Srv2 : constant Peer_Handle := Server_New_Same_Ctx (B_Srv);
               Cli2   : Client_Session;
            begin
               if Saved_T13.Valid then
                  C_Cfg.Resume_Ticket := Saved_T13;
               else
                  C_Cfg.TLS12_Resume_Ticket := Saved_T12;
               end if;
               Cli2 := SPARKTLS.Client.Configure (C_Cfg, Test_Pool.Handshakes);
               B_RC := 0;
               for Round in 1 .. 40 loop
                  for Step in 1 .. 16 loop
                     SPARKTLS.Client.Advance (Cli2, Test_Pool.Handshakes, Act);
                     exit when Act in Need_Input | Error_Alert | Shutdown;
                     exit when State (Cli2) in Connected | Error_State | Closed;
                  end loop;
                  Drain_All (Cli2, C_Out, C_N);
                  if C_N > 0 then
                     B_RC := Peer_Feed (B_Srv2, C_Out (0)'Address, size_t (C_N));
                  end if;
                  B_RC := Peer_Step_Handshake (B_Srv2, Err_V'Access, Al_V'Access);
                  S_N := Peer_Drain (B_Srv2, S_Out (0)'Address, 65536);
                  if S_N > 0 then
                     Feed_All (Cli2, S_Out (0 .. N32 (S_N) - 1));
                  end if;
                  exit when State (Cli2) = Connected and then B_RC = 1;
                  exit when State (Cli2) in Error_State | Closed or else B_RC = -1;
               end loop;
               Check (Tag & " session resumption (Was_Resumed + BSSL reused)",
                      State (Cli2) = Connected and then B_RC = 1
                      and then SPARKTLS.Client.Was_Resumed (Cli2)
                      and then Peer_Session_Reused (B_Srv2) = 1);
               if State (Cli2) = Connected and then B_RC = 1 then
                  Check_Exporter_Parity (Tag & " [resumed]", Cli2, B_Srv2);
               end if;
               Drop (Cli2, Test_Pool.Handshakes);
               Peer_Free (B_Srv2);
            end;
         elsif Do_Resume then
            Check (Tag & " ticket received for resumption", False);
         end if;

         Peer_Free (B_Srv);
      end Run_SPARK_Cli_BSSL_Srv;

      --  BoringSSL Client <-> SPARKTLS Server
      procedure Run_BSSL_Cli_SPARK_Srv
        (Tag           : String;
         Ver           : Version_Policy;
         Min_V, Max_V  : Unsigned_16;
         Srv_Id        : Id_Ptr;
         PQ            : Boolean;
         MTLS          : Boolean;
         Do_Key_Update : Boolean;
         Do_Resume     : Boolean;
         Max_Chunk     : N32)
      is
         Cert_C  : constant char_array := To_C (if MTLS then P256_Cert else "");
         Key_C   : constant char_array := To_C (if MTLS then P256_Key else "");
         CA_C    : constant char_array := To_C (if Srv_Id = G_RSA_Id then RSA_Cert else P256_Cert);
         B_Cli   : Peer_Handle := Peer_New
           (0, Min_V, Max_V, Cert_C, Key_C, CA_C, 0,
            (if PQ then 1 else 0), SNI_C, System.Null_Address, 0, 1);
         S_Cfg   : Config;
         Srv     : Server_Session;
         Act     : Action;
         C_Out, S_Out : Byte_Seq (0 .. 65535);
         S_N     : N32;
         C_N     : size_t;
         Err_V   : aliased Unsigned_32 := 0;
         Al_V    : aliased int := -1;
         B_RC    : int := 0;
         App_Msg : constant Byte_Seq (0 .. 31) := (others => 16#33#);
         App_Rep : constant Byte_Seq (0 .. 31) := (others => 16#99#);
         Recv    : Byte_Seq (0 .. 63) := (others => 0);
         RN      : N32 := 0;
         BW      : N32 := 0;
         B_Read  : int := 0;
         Got_Msg : Boolean := False;
         Got_Rep : Boolean := False;
      begin
         S_Cfg.Versions := Ver;
         S_Cfg.Local := Srv_Id.all'Unchecked_Access;
         S_Cfg.Verify_Mode := Mode_RFC5280;
         S_Cfg.Offer_Post_Quantum := PQ;
         S_Cfg.Get_Time := Valid_Now'Unrestricted_Access;
         S_Cfg.Get_Active_TEK := SPARKTLS.Ticket_Keys.Get_Active_TEK'Access;
         S_Cfg.Get_TEK_By_Id  := SPARKTLS.Ticket_Keys.Get_TEK_By_Id'Access;
         if MTLS then
            S_Cfg.Request_Client_Cert := True;
            S_Cfg.Require_Client_Cert := True;
            S_Cfg.Trust := G_Trust.all'Unchecked_Access;
         end if;

         Srv := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);

         for Round in 1 .. 40 loop
            B_RC := Peer_Step_Handshake (B_Cli, Err_V'Access, Al_V'Access);
            C_N := Peer_Drain (B_Cli, C_Out (0)'Address, 65536);
            if C_N > 0 then
               Feed_Chunked (Srv, C_Out (0 .. N32 (C_N) - 1), Max_Chunk);
            end if;
            for Step in 1 .. 16 loop
               SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
               exit when Act in Need_Input | Error_Alert | Shutdown;
               exit when State (Srv) in Connected | Error_State | Closed;
            end loop;
            Drain_All (Srv, S_Out, S_N);
            if S_N > 0 then
               B_RC := Peer_Feed (B_Cli, S_Out (0)'Address, size_t (S_N));
            end if;
            B_RC := Peer_Step_Handshake (B_Cli, Err_V'Access, Al_V'Access);
            exit when State (Srv) = Connected and then B_RC = 1;
            exit when State (Srv) in Error_State | Closed or else B_RC = -1;
         end loop;

         if State (Srv) /= Connected or else B_RC /= 1 then
            declare
               EBuf : char_array (0 .. 255) := (others => nul);
            begin
               Err_String (Err_V, EBuf, 256);
               Put_Line ("    [B->S diag] SrvSt=" & Connection_State'Pos (State (Srv))'Image
                         & " SrvErr=" & Error_Code'Pos (Last_Error (Srv))'Image
                         & " B_RC=" & B_RC'Image & " B_Al=" & Al_V'Image
                         & " B_Err=" & To_Ada (EBuf));
            end;
         end if;
         Check (Tag & " handshake connected",
                State (Srv) = Connected and then B_RC = 1);
         if State (Srv) = Connected and then B_RC = 1 then
            Check_Exporter_Parity (Tag, Srv, B_Cli);

            if Do_Key_Update then
               --  Initiate KeyUpdate on BoringSSL first, flush to SPARKTLS Server,
               --  then also trigger SPARKTLS Server KeyUpdate + pump replies.
               B_RC := Peer_Key_Update (B_Cli, 1);
               Request_Key_Update (Srv);
            end if;

            --  BoringSSL Client -> SPARKTLS Server
            B_RC := Peer_Write (B_Cli, App_Msg (0)'Address, 32);
            --  Pump bidirectional records (handles KeyUpdate + NST + AppData)
            Write_Plaintext (Srv, App_Rep, BW);
            for Pump in 1 .. 8 loop
               C_N := Peer_Drain (B_Cli, C_Out (0)'Address, 65536);
               if C_N > 0 then
                  Feed_Chunked (Srv, C_Out (0 .. N32 (C_N) - 1), Max_Chunk);
               end if;
               for Step in 1 .. 32 loop
                  SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
                  if Act = Plaintext_Ready or else Has_Plaintext (Srv) then
                     Read_Plaintext (Srv, Recv, RN);
                     if RN = 32 and then Recv (0 .. 31) = App_Msg then
                        Got_Msg := True;
                     end if;
                  end if;
                  exit when Act in Need_Input | Error_Alert | Shutdown;
               end loop;
               if BW = 0 then
                  Write_Plaintext (Srv, App_Rep, BW);
               end if;
               Drain_All (Srv, S_Out, S_N);
               if S_N > 0 then
                  B_RC := Peer_Feed (B_Cli, S_Out (0)'Address, size_t (S_N));
               end if;
               for RTry in 1 .. 4 loop
                  B_Read := Peer_Read (B_Cli, Recv (0)'Address, 64);
                  if B_Read = 32 and then Recv (0 .. 31) = App_Rep then
                     Got_Rep := True;
                  end if;
                  exit when B_Read <= 0;
               end loop;
               exit when Got_Msg and then Got_Rep;
            end loop;
            Check (Tag & " bidirectional app data", Got_Msg and then Got_Rep);

            --  Clean bidirectional close_notify
            SPARKTLS.Server.Close_Notify (Srv);
            Drain_All (Srv, S_Out, S_N);
            if S_N > 0 then
               B_RC := Peer_Feed (B_Cli, S_Out (0)'Address, size_t (S_N));
               B_Read := Peer_Read (B_Cli, Recv (0)'Address, 64);
               B_RC := Peer_Shutdown (B_Cli);
               C_N := Peer_Drain (B_Cli, C_Out (0)'Address, 65536);
               if C_N > 0 then
                  Feed_All (Srv, C_Out (0 .. N32 (C_N) - 1));
                  SPARKTLS.Server.Advance (Srv, Test_Pool.Handshakes, Act);
               end if;
            end if;
            Check (Tag & " clean close_notify -> Closed", State (Srv) = Closed);
         end if;
         Drop (Srv, Test_Pool.Handshakes);

         --  Second connection: BoringSSL Client resumes against SPARKTLS Server!
         if Do_Resume and then Peer_Has_Saved_Session (B_Cli) = 1 then
            declare
               B_Cli2 : constant Peer_Handle := Peer_New_Resuming (B_Cli, SNI_C);
               Srv2   : Server_Session := SPARKTLS.Server.Configure (S_Cfg, Test_Pool.Handshakes);
            begin
               B_RC := 0;
               for Round in 1 .. 40 loop
                  B_RC := Peer_Step_Handshake (B_Cli2, Err_V'Access, Al_V'Access);
                  C_N := Peer_Drain (B_Cli2, C_Out (0)'Address, 65536);
                  if C_N > 0 then
                     Feed_All (Srv2, C_Out (0 .. N32 (C_N) - 1));
                  end if;
                  for Step in 1 .. 16 loop
                     SPARKTLS.Server.Advance (Srv2, Test_Pool.Handshakes, Act);
                     exit when Act in Need_Input | Error_Alert | Shutdown;
                     exit when State (Srv2) in Connected | Error_State | Closed;
                  end loop;
                  Drain_All (Srv2, S_Out, S_N);
                  if S_N > 0 then
                     B_RC := Peer_Feed (B_Cli2, S_Out (0)'Address, size_t (S_N));
                  end if;
                  B_RC := Peer_Step_Handshake (B_Cli2, Err_V'Access, Al_V'Access);
                  exit when State (Srv2) = Connected and then B_RC = 1;
                  exit when State (Srv2) in Error_State | Closed or else B_RC = -1;
               end loop;
               Check (Tag & " session resumption (BSSL reused)",
                      State (Srv2) = Connected and then B_RC = 1
                      and then Peer_Session_Reused (B_Cli2) = 1);
               if State (Srv2) = Connected and then B_RC = 1 then
                  Check_Exporter_Parity (Tag & " [resumed]", Srv2, B_Cli2);
               end if;
               Drop (Srv2, Test_Pool.Handshakes);
               Peer_Free (B_Cli2);
            end;
         elsif Do_Resume then
            Check (Tag & " BoringSSL saved ticket for resumption", False);
         end if;

         Peer_Free (B_Cli);
      end Run_BSSL_Cli_SPARK_Srv;

   begin
      Put_Line ("=== Mode 4: Bidirectional Live Interop & Exporter Parity (SPARKTLS <-> BoringSSL) ===");

      --  SPARKTLS Client <-> BoringSSL Server
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.3 P256 + KU + Resume",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, P256_Cert, P256_Key,
                              PQ => False, MTLS => False, Do_Key_Update => True, Do_Resume => True, Max_Chunk => 65535);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.3 RSA2048 + 7B chunking",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, RSA_Cert, RSA_Key,
                              PQ => False, MTLS => False, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 7);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.3 PQ X25519MLKEM768",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, P256_Cert, P256_Key,
                              PQ => True, MTLS => False, Do_Key_Update => True, Do_Resume => False, Max_Chunk => 113);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.3 mTLS",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, P256_Cert, P256_Key,
                              PQ => False, MTLS => True, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 65535);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.2 P256 + RFC5077 Resume",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, P256_Cert, P256_Key,
                              PQ => False, MTLS => False, Do_Key_Update => False, Do_Resume => True, Max_Chunk => 65535);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.2 RSA2048 + 5B chunking",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, RSA_Cert, RSA_Key,
                              PQ => False, MTLS => False, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 5);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.2 mTLS",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, P256_Cert, P256_Key,
                              PQ => False, MTLS => True, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 65535);

      --  BoringSSL Client <-> SPARKTLS Server
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.3 P256 + KU + Resume",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, G_P256_Id,
                              PQ => False, MTLS => False, Do_Key_Update => True, Do_Resume => True, Max_Chunk => 65535);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.3 RSA2048 + 7B chunking",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, G_RSA_Id,
                              PQ => False, MTLS => False, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 7);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.3 PQ X25519MLKEM768",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, G_P256_Id,
                              PQ => True, MTLS => False, Do_Key_Update => True, Do_Resume => False, Max_Chunk => 113);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.3 mTLS",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, G_P256_Id,
                              PQ => False, MTLS => True, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 65535);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.2 P256 + RFC5077 Resume",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, G_P256_Id,
                              PQ => False, MTLS => False, Do_Key_Update => False, Do_Resume => True, Max_Chunk => 65535);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.2 RSA2048 + 5B chunking",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, G_RSA_Id,
                              PQ => False, MTLS => False, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 5);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.2 mTLS",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, G_P256_Id,
                              PQ => False, MTLS => True, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 65535);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.3 PQ + KU + 1B chunking",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, P256_Cert, P256_Key,
                              PQ => True, MTLS => False, Do_Key_Update => True, Do_Resume => False, Max_Chunk => 1);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.3 PQ + KU + 1B chunking",
                              TLS_1_3_Only, TLS_1_3_Wire, TLS_1_3_Wire, G_P256_Id,
                              PQ => True, MTLS => False, Do_Key_Update => True, Do_Resume => False, Max_Chunk => 1);
      Run_SPARK_Cli_BSSL_Srv ("M4 S->B TLS1.2 mTLS + 1B chunking",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, P256_Cert, P256_Key,
                              PQ => False, MTLS => True, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 1);
      Run_BSSL_Cli_SPARK_Srv ("M4 B->S TLS1.2 mTLS + 1B chunking",
                              TLS_1_2_Only, TLS_1_2_Wire, TLS_1_2_Wire, G_P256_Id,
                              PQ => False, MTLS => True, Do_Key_Update => False, Do_Resume => False, Max_Chunk => 1);
   end Run_Mode_4;
   pragma No_Inline (Run_Mode_4);

   RBG_OK, ID1_OK, ID2_OK, TR1_OK, TR2_OK : Boolean := False;
   M1_Iters : Natural := 5_000;
   M2_Iters : Natural := 2_000;
   M3_Iters : Natural := 2_000;
begin
   if Ada.Command_Line.Argument_Count >= 1 then
      M1_Iters := Natural'Value (Ada.Command_Line.Argument (1));
   end if;
   if Ada.Command_Line.Argument_Count >= 2 then
      M2_Iters := Natural'Value (Ada.Command_Line.Argument (2));
   end if;
   if Ada.Command_Line.Argument_Count >= 3 then
      M3_Iters := Natural'Value (Ada.Command_Line.Argument (3));
   end if;

   Put_Line ("=== SPARKTLS vs BoringSSL 4-Mode In-Process Differential Fuzzing Suite (-gnata) ===");

   SPARKTLS.RBG.Init (RBG_OK, Mode => Non_FIPS);
   Check ("Setup: RBG.Init", RBG_OK);

   SPARKTLS.Ticket_Keys.Initialize (Clock => Valid_Now'Unrestricted_Access);

   G_P256_Id := new Identity;
   G_RSA_Id  := new Identity;
   G_Trust   := new Trust_Store;

   SPARKTLS.Credentials.Load_Identity (G_P256_Id.all, P256_Cert, P256_Key, ID1_OK);
   SPARKTLS.Credentials.Load_Identity (G_RSA_Id.all, RSA_Cert, RSA_Key, ID2_OK);
   SPARKTLS.Credentials.Load_Trust_Store (G_Trust.all, P256_Cert, TR1_OK);
   declare
      RSA_Trust : constant Trust_Ptr := new Trust_Store;
   begin
      SPARKTLS.Credentials.Load_Trust_Store (RSA_Trust.all, RSA_Cert, TR2_OK);
      if TR2_OK and then RSA_Trust.Root_Count > 0 then
         --  Append RSA self-signed test cert into G_Trust too!
         declare
            RLen   : constant X509.N32 := RSA_Trust.Roots (0).DER_Len;
            Add_OK : Boolean := False;
         begin
            SPARKTLS.Cert_Verify.Add_Root
              (G_Trust.all, RSA_Trust.Roots (0).DER (0 .. RLen - 1), Add_OK);
            TR2_OK := TR2_OK and then Add_OK;
         end;
      end if;
   end;
   Check ("Setup: load P256 + RSA identities and trust anchors",
          ID1_OK and then ID2_OK and then TR1_OK and then TR2_OK);

   Run_Mode_4;
   Run_Mode_1 (M1_Iters);
   Run_Mode_2 (M2_Iters);
   Run_Mode_3 (M3_Iters);

   SPARKTLS.RBG.Shutdown;

   Put_Line ("=== Diff_Fuzz_TLS Complete: " & Total_Pass'Image & " passed,"
             & Total_Fail'Image & " failed ===");
   if Total_Fail > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Diff_Fuzz_TLS;
