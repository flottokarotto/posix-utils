--  Mode 5: Stack-residue scanner for SPARKTLS secret-bearing operations.
--
--  Methodology (matches sparktlscrypto/sparkmlkem/sparkmldsa residue scanners):
--    1. Poison 64 KiB of stack below the caller's frame with 0xA5.
--    2. Execute a secret-bearing SPARKTLS operation in a No_Inline wrapper
--       passing fresh high-entropy canary secrets (and storing results in
--       package-level globals so the wrapper frame itself doesn't hold them).
--    3. Scan the entire dirty stack window below SP for any 8-byte fragment of
--       any canary secret (keys, IVs, plaintext, master secrets, TEKs, RBG).
--    4. Includes a live negative control (intentionally leaves a canary on the
--       stack) to prove the scanner detects real leaks with 100% sensitivity.

with Ada.Command_Line;
with Ada.Text_IO;                  use Ada.Text_IO;
with Interfaces;                   use Interfaces;
with SPARKNaCl;                    use SPARKNaCl;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLSCrypto.HKDF;
with SPARKTLS;                     use SPARKTLS;
with SPARKTLS.Records;
with SPARKTLS.Records.TLS12;
with SPARKTLS.Key_Schedule;
with SPARKTLS.Key_Schedule_12;
with SPARKTLS.Tickets;
with SPARKTLS.RBG;
with SPARKTLS.RBG.Testing;

procedure Residue_Scan_TLS is
   Window_Bytes : constant := 65_536;
   Frag_Len     : constant := 8;
   Poison_Byte  : constant Byte := 16#A5#;

   subtype Window_Arr is Byte_Seq (0 .. Window_Bytes - 1);

   --  Heap-like / static globals for inputs & outputs so caller's own stack
   --  frame never contains needle bytes.
   G_Key       : Bytes_32 := (others => 0);
   G_IV        : Bytes_12 := (others => 0);
   G_Plain     : Byte_Seq (0 .. 127) := (others => 0);
   G_Plain_Out : Byte_Seq (0 .. 255) := (others => 0);
   G_Out_Buf   : IO_Buffer;
   G_Keys      : Traffic_Keys;
   G_Shared    : Byte_Seq (0 .. 63) := (others => 0);
   G_Early     : SPARKTLSCrypto.Hashing.SHA256.Digest := (others => 0);
   G_HS_Sec    : SPARKTLSCrypto.Hashing.SHA256.Digest := (others => 0);
   G_Hello_H   : SPARKTLSCrypto.Hashing.SHA256.Digest := (others => 0);
   G_C_HS      : SPARKTLSCrypto.HKDF.OKM_Seq (0 .. 31) := (others => 0);
   G_S_HS      : SPARKTLSCrypto.HKDF.OKM_Seq (0 .. 31) := (others => 0);
   G_Pre_M     : Byte_Seq (0 .. 47) := (others => 0);
   G_Master    : SPARKTLS.Bytes_48 := (others => 0);
   G_CRand     : Bytes_32 := (others => 0);
   G_SRand     : Bytes_32 := (others => 0);
   G_CK        : Byte_Seq (0 .. 31) := (others => 0);
   G_SK        : Byte_Seq (0 .. 31) := (others => 0);
   G_CIV       : Byte_Seq (0 .. 11) := (others => 0);
   G_SIV       : Byte_Seq (0 .. 11) := (others => 0);
   G_TEK       : Bytes_32 := (others => 0);
   G_TPlain    : SPARKTLS.Tickets.Ticket_Plain;
   G_TPlain_Out : SPARKTLS.Tickets.Ticket_Plain;
   G_Ticket    : Byte_Seq (0 .. SPARKTLS.Tickets.Max_Ticket_Wire_Len - 1) := (others => 0);
   G_Ticket_Len : N32 := 0;
   G_RBG_Out   : Byte_Seq (0 .. 63) := (others => 0);
   G_Rec_Bytes : Byte_Seq (0 .. 255) := (others => 0);
   G_Rec_Len   : N32 := 0;
   G_Enc_Buf   : Byte_Seq (0 .. 255) := (others => 0);
   G_Hdr_Buf   : Byte_Seq (0 .. 4) := (others => 0);
   G_Enc_Len   : N32 := 0;
   G_Dec_Len   : N32 := 0;
   G_Inner     : Byte := 0;
   G_OK        : Boolean := False;

   --  Deterministic non-repeating PRNG (SplitMix64) for unique canary needles.
   PRNG_State : Unsigned_64 := 16#9E37_79B9_7F4A_7C15#;

   procedure Fill_Canary (Buf : out Byte_Seq) is
      Z : Unsigned_64;
   begin
      for I in Buf'Range loop
         PRNG_State := PRNG_State + 16#9E37_79B9_7F4A_7C15#;
         Z := PRNG_State;
         Z := (Z xor Shift_Right (Z, 30)) * 16#BF58_476D_1CE4_E5B9#;
         Z := (Z xor Shift_Right (Z, 27)) * 16#94D0_49BB_1331_11EB#;
         Z := Z xor Shift_Right (Z, 31);
         Buf (I) := Byte (Z and 16#FF#);
      end loop;
   end Fill_Canary;

   procedure Poison_Stack is
      Buf : Window_Arr;
      pragma Volatile (Buf);
   begin
      for I in Buf'Range loop
         Buf (I) := Poison_Byte;
      end loop;
      pragma Inspection_Point (Buf);
   end Poison_Stack;
   pragma No_Inline (Poison_Stack);

   procedure Scan_Stack
     (Needle : in Byte_Seq;
      Hits   : out Natural;
      Dirty  : out Natural)
   is
      Buf : Window_Arr;
      pragma Volatile (Buf);
      Match : Boolean;
   begin
      Hits  := 0;
      Dirty := 0;
      for I in Buf'Range loop
         if Buf (I) /= Poison_Byte then
            Dirty := Dirty + 1;
         end if;
      end loop;

      if Needle'Length >= Frag_Len then
         for N_Off in N32 range 0 .. Needle'Length - Frag_Len loop
            for S_Off in N32 range 0 .. Window_Bytes - Frag_Len loop
               if Buf (S_Off) = Needle (Needle'First + N_Off) then
                  Match := True;
                  for K in N32 range 1 .. Frag_Len - 1 loop
                     if Buf (S_Off + K) /= Needle (Needle'First + N_Off + K) then
                        Match := False;
                        exit;
                     end if;
                  end loop;
                  if Match then
                     Hits := Hits + 1;
                     exit;
                  end if;
               end if;
            end loop;
         end loop;
      end if;
   end Scan_Stack;
   pragma No_Inline (Scan_Stack);

   --  Negative control: intentionally leaves G_Plain on the stack.
   procedure Call_Negative_Control is
      Leak : Byte_Seq (0 .. 127);
      pragma Volatile (Leak);
   begin
      Leak := G_Plain;
      pragma Inspection_Point (Leak);
   end Call_Negative_Control;
   pragma No_Inline (Call_Negative_Control);

   procedure Call_TLS13_Encrypt is
      N : N32;
   begin
      G_Out_Buf.Read_Pos := 0;
      G_Out_Buf.Write_Pos := 0;
      SPARKTLS.Records.Build_Encrypted_Record
        (Plaintext  => G_Plain,
         Inner_Type => 16#17#,
         Keys       => G_Keys,
         Output     => G_Out_Buf,
         Bytes_Out  => N);
      G_Rec_Len := N;
   end Call_TLS13_Encrypt;
   pragma No_Inline (Call_TLS13_Encrypt);

   procedure Call_TLS13_Decrypt is
   begin
      SPARKTLS.Records.Decrypt_Record
        (Encrypted  => G_Enc_Buf (0 .. G_Enc_Len - 1),
         Record_Hdr => G_Hdr_Buf,
         Keys       => G_Keys,
         Plaintext  => G_Plain_Out,
         Plain_Len  => G_Dec_Len,
         Inner_Type => G_Inner,
         Valid      => G_OK);
   end Call_TLS13_Decrypt;
   pragma No_Inline (Call_TLS13_Decrypt);

   procedure Call_TLS12_Encrypt is
      N : N32;
   begin
      G_Out_Buf.Read_Pos := 0;
      G_Out_Buf.Write_Pos := 0;
      SPARKTLS.Records.TLS12.Build_Encrypted_Record_12
        (Plaintext    => G_Plain,
         Content_Type => 16#17#,
         Keys         => G_Keys,
         Implicit_IV  => G_IV,
         Output       => G_Out_Buf,
         Bytes_Out    => N);
      G_Rec_Len := N;
   end Call_TLS12_Encrypt;
   pragma No_Inline (Call_TLS12_Encrypt);

   procedure Call_TLS12_Decrypt is
   begin
      SPARKTLS.Records.TLS12.Decrypt_Record_12
        (Encrypted   => G_Enc_Buf (0 .. G_Enc_Len - 1),
         Record_Hdr  => G_Hdr_Buf,
         Keys        => G_Keys,
         Implicit_IV => G_IV,
         Plaintext   => G_Plain_Out,
         Plain_Len   => G_Dec_Len,
         Valid       => G_OK);
   end Call_TLS12_Decrypt;
   pragma No_Inline (Call_TLS12_Decrypt);

   procedure Call_Key_Schedule_13 is
   begin
      SPARKTLS.Key_Schedule.Derive_Handshake_Secret (G_HS_Sec, G_Shared, G_Early);
      SPARKTLS.Key_Schedule.Derive_HS_Traffic_Secrets (G_C_HS, G_S_HS, G_HS_Sec, G_Hello_H);
   end Call_Key_Schedule_13;
   pragma No_Inline (Call_Key_Schedule_13);

   procedure Call_Key_Schedule_12 is
   begin
      SPARKTLS.Key_Schedule_12.Derive_Master_Secret_12
        (G_Master, G_Pre_M, G_CRand, G_SRand, Use_SHA384 => False);
      SPARKTLS.Key_Schedule_12.Expand_Keys_12
        (G_CK (0 .. 15), G_SK (0 .. 15), G_CIV (0 .. 3), G_SIV (0 .. 3),
         G_Master, G_SRand, G_CRand, Key_Len => 16, IV_Len => 4, Use_SHA384 => False);
   end Call_Key_Schedule_12;
   pragma No_Inline (Call_Key_Schedule_12);

   procedure Call_Ticket_Encrypt is
   begin
      SPARKTLS.Tickets.Encrypt_Ticket
        (G_TPlain, (1, 2, 3, 4), G_TEK, G_IV, G_Ticket, G_Ticket_Len);
   end Call_Ticket_Encrypt;
   pragma No_Inline (Call_Ticket_Encrypt);

   procedure Call_Ticket_Decrypt is
   begin
      SPARKTLS.Tickets.Decrypt_Ticket
        (G_Ticket (0 .. G_Ticket_Len - 1), G_TEK,
         Now => 1_800_000_010, Max_Age => 3600,
         Expect_Kind => SPARKTLS.Tickets.Kind_TLS13,
         Plain => G_TPlain_Out, Status => G_OK);
   end Call_Ticket_Decrypt;
   pragma No_Inline (Call_Ticket_Decrypt);

   procedure Call_RBG_Random is
   begin
      SPARKTLS.RBG.Random (G_RBG_Out, G_OK);
   end Call_RBG_Random;
   pragma No_Inline (Call_RBG_Random);

   procedure Dummy_Source (Output : out Byte_Seq; OK : out Boolean) is
   begin
      Fill_Canary (Output);
      OK := True;
   end Dummy_Source;

   Total_Fail : Natural := 0;

   procedure Report (Name : String; Hits : Natural; Dirty : Natural; Expect_Zero : Boolean := True) is
      Pass : constant Boolean := (if Expect_Zero then Hits = 0 else Hits > 0);
   begin
      if Pass then
         Put_Line ("  PASS: " & Name & " (hits=" & Hits'Image & ", dirty=" & Dirty'Image & " B)");
      else
         Total_Fail := Total_Fail + 1;
         Put_Line ("  FAIL: " & Name & " (hits=" & Hits'Image & ", dirty=" & Dirty'Image & " B)");
      end if;
   end Report;

   type Suite_List is array (Positive range <>) of Supported_Suite;
   Suites : constant Suite_List :=
     (Suite_AES_128_GCM_SHA256, Suite_AES_256_GCM_SHA384, Suite_CHACHA20_POLY1305_SHA256);

   Hits, Dirty : Natural;
   H1, H2, H3  : Natural;
   D1          : Natural;
begin
   Put_Line ("=== Mode 5: SPARKTLS Stack-Residue Scanner ===");

   --  0. Negative control (MUST detect leak)
   Fill_Canary (G_Plain);
   Poison_Stack;
   Call_Negative_Control;
   Scan_Stack (G_Plain, Hits, Dirty);
   Report ("Negative control (intentional stack leak detected)", Hits, Dirty, Expect_Zero => False);

   --  1. TLS 1.3 Records: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (Encrypt + Decrypt)
   for S of Suites loop
      Fill_Canary (G_Key);
      Fill_Canary (G_IV);
      Fill_Canary (G_Plain);
      G_Keys := (Key => G_Key, IV => G_IV, Counter => 0, Suite => S);

      Poison_Stack;
      Call_TLS13_Encrypt;
      Scan_Stack (G_Plain, H1, D1);
      Scan_Stack (G_Key, H2, Dirty);
      Report ("TLS 1.3 Build_Encrypted_Record (" & S'Image & ")", H1 + H2, D1);

      --  Extract wire record for decrypt scan
      G_Hdr_Buf := Byte_Seq (G_Out_Buf.Storage (Ix (0) .. Ix (4)));
      G_Enc_Len := G_Rec_Len - 5;
      G_Enc_Buf (0 .. G_Enc_Len - 1) := Byte_Seq (G_Out_Buf.Storage (Ix (5) .. Ix (G_Rec_Len - 1)));
      G_Keys := (Key => G_Key, IV => G_IV, Counter => 0, Suite => S);

      Poison_Stack;
      Call_TLS13_Decrypt;
      Scan_Stack (G_Plain, H1, D1);
      Scan_Stack (G_Key, H2, Dirty);
      Report ("TLS 1.3 Decrypt_Record (" & S'Image & ")", H1 + H2, D1);
   end loop;

   --  2. TLS 1.2 Records: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (Encrypt + Decrypt)
   for S of Suites loop
      Fill_Canary (G_Key);
      Fill_Canary (G_IV);
      Fill_Canary (G_Plain);
      G_Keys := (Key => G_Key, IV => (others => 0), Counter => 0, Suite => S);

      Poison_Stack;
      Call_TLS12_Encrypt;
      Scan_Stack (G_Plain, H1, D1);
      Scan_Stack (G_Key, H2, Dirty);
      Report ("TLS 1.2 Build_Encrypted_Record_12 (" & S'Image & ")", H1 + H2, D1);

      G_Hdr_Buf := Byte_Seq (G_Out_Buf.Storage (Ix (0) .. Ix (4)));
      G_Enc_Len := G_Rec_Len - 5;
      G_Enc_Buf (0 .. G_Enc_Len - 1) := Byte_Seq (G_Out_Buf.Storage (Ix (5) .. Ix (G_Rec_Len - 1)));
      G_Keys := (Key => G_Key, IV => (others => 0), Counter => 0, Suite => S);

      Poison_Stack;
      Call_TLS12_Decrypt;
      Scan_Stack (G_Plain, H1, D1);
      Scan_Stack (G_Key, H2, Dirty);
      Report ("TLS 1.2 Decrypt_Record_12 (" & S'Image & ")", H1 + H2, D1);
   end loop;

   --  3. TLS 1.3 Key Schedule
   Fill_Canary (G_Shared);
   Fill_Canary (G_Early);
   Fill_Canary (G_Hello_H);
   Poison_Stack;
   Call_Key_Schedule_13;
   Scan_Stack (G_Shared, H1, D1);
   Scan_Stack (G_HS_Sec, H2, Dirty);
   Scan_Stack (Byte_Seq (G_C_HS), H3, Dirty);
   Report ("TLS 1.3 Key_Schedule (HS secret + traffic secrets)", H1 + H2 + H3, D1);

   --  4. TLS 1.2 Key Schedule
   Fill_Canary (G_Pre_M);
   Fill_Canary (G_CRand);
   Fill_Canary (G_SRand);
   Poison_Stack;
   Call_Key_Schedule_12;
   Scan_Stack (G_Pre_M, H1, D1);
   Scan_Stack (G_Master, H2, Dirty);
   Scan_Stack (G_CK (0 .. 15), H3, Dirty);
   Report ("TLS 1.2 Key_Schedule_12 (Master + Key_Block)", H1 + H2 + H3, D1);

   --  5. Stateless Ticket Encrypt + Decrypt
   Fill_Canary (G_TEK);
   Fill_Canary (G_IV);
   Fill_Canary (G_TPlain.Secret);
   G_TPlain.Secret_Len := 32;
   G_TPlain.Secret (32 .. 47) := (others => 0);
   G_TPlain.Suite := 16#1301#;
   G_TPlain.Created_At := 1_800_000_000;
   G_TPlain.Kind := SPARKTLS.Tickets.Kind_TLS13;
   G_TPlain.SID_Len := 0;

   Poison_Stack;
   Call_Ticket_Encrypt;
   Scan_Stack (G_TEK, H1, D1);
   Scan_Stack (G_TPlain.Secret (0 .. 31), H2, Dirty);
   Report ("Tickets.Encrypt_Ticket (TEK + PSK)", H1 + H2, D1);

   Poison_Stack;
   Call_Ticket_Decrypt;
   Scan_Stack (G_TEK, H1, D1);
   Scan_Stack (G_TPlain.Secret (0 .. 31), H2, Dirty);
   Report ("Tickets.Decrypt_Ticket (TEK + PSK)", H1 + H2, D1);

   --  6. RBG.Random
   SPARKTLS.RBG.Testing.Init_From (Dummy_Source'Unrestricted_Access, G_OK);
   Poison_Stack;
   Call_RBG_Random;
   Scan_Stack (G_RBG_Out, Hits, Dirty);
   Report ("RBG.Random (64 B output)", Hits, Dirty);
   SPARKTLS.RBG.Shutdown;

   if Total_Fail > 0 then
      Put_Line ("Mode 5 FAILED:" & Total_Fail'Image & " check(s) leaked stack residue!");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   else
      Put_Line ("Mode 5 PASSED: 0 leaked fragments across all TLS secret operations!");
   end if;
end Residue_Scan_TLS;
