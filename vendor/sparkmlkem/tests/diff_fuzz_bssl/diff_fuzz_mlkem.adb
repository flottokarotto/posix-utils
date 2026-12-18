--  Differential fuzzer: SPARKMLKEM vs BoringSSL (ML-KEM-768 and ML-KEM-1024).
--  Verifies bit-for-bit equivalence across:
--    1. Deterministic KeyGen(d, z) -> EK and DK
--    2. EK modulus validation (valid EKs, random bytes, 12-bit coeff boundaries 3328/3329/4095)
--    3. Deterministic Encaps(ek, m) -> CT and Shared Secret
--    4. Decaps(ct, dk) -> Shared Secret (valid CT + mutated/zero/0xFF/random implicit rejection)

with Ada.Command_Line;
with Ada.Text_IO;        use Ada.Text_IO;
with Interfaces;         use Interfaces;
with Interfaces.C;       use Interfaces.C;
with System;
with MLKEM;              use MLKEM;
with MLKEM.ML_KEM_768;
with MLKEM.ML_KEM_1024;

procedure Diff_Fuzz_MLKEM is
   package K768  renames MLKEM.ML_KEM_768;
   package K1024 renames MLKEM.ML_KEM_1024;

   function BSSL_768_KeyGen
     (Seed64 : System.Address;
      EK_Out : System.Address;
      DK_Out : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mlkem768_keygen";

   function BSSL_768_EK_Valid
     (EK : System.Address; EK_Len : size_t) return int
     with Import, Convention => C, External_Name => "bssl_mlkem768_ek_valid";

   function BSSL_768_Encaps
     (EK     : System.Address;
      M32    : System.Address;
      CT_Out : System.Address;
      SS_Out : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mlkem768_encaps";

   function BSSL_768_Decap
     (DK     : System.Address;
      CT     : System.Address;
      SS_Out : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mlkem768_decap";

   function BSSL_1024_KeyGen
     (Seed64 : System.Address;
      EK_Out : System.Address;
      DK_Out : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mlkem1024_keygen";

   function BSSL_1024_EK_Valid
     (EK : System.Address; EK_Len : size_t) return int
     with Import, Convention => C, External_Name => "bssl_mlkem1024_ek_valid";

   function BSSL_1024_Encaps
     (EK     : System.Address;
      M32    : System.Address;
      CT_Out : System.Address;
      SS_Out : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mlkem1024_encaps";

   function BSSL_1024_Decap
     (DK     : System.Address;
      CT     : System.Address;
      SS_Out : System.Address) return int
     with Import, Convention => C, External_Name => "bssl_mlkem1024_decap";

   --  xoshiro256** PRNG
   S0 : Unsigned_64 := 16#CAFE_BABE_1234_5678#;
   S1 : Unsigned_64 := 16#DEAD_BEEF_9ABC_DEF0#;
   S2 : Unsigned_64 := 16#0123_4567_89AB_CDEF#;
   S3 : Unsigned_64 := 16#FEDC_BA98_7654_3210#;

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

   --  Overwrite a specific 12-bit coefficient index (0 .. 256*K - 1) in EK.
   procedure Set_Coeff12 (EK : in out Byte_Seq; Idx : Natural; Val : Unsigned_16) is
      Pair_Base : constant I32 := I32 (EK'First) + I32 (Idx / 2) * 3;
      V         : constant Unsigned_16 := Val and 16#0FFF#;
   begin
      if Idx mod 2 = 0 then
         EK (Pair_Base)     := Byte (V and 16#FF#);
         EK (Pair_Base + 1) := (EK (Pair_Base + 1) and 16#F0#) or Byte (Shift_Right (V, 8));
      else
         EK (Pair_Base + 1) := (EK (Pair_Base + 1) and 16#0F#) or Byte (Shift_Left (V and 16#0F#, 4));
         EK (Pair_Base + 2) := Byte (Shift_Right (V, 4));
      end if;
   end Set_Coeff12;

   Rounds      : Natural := 5000;
   Divergences : Natural := 0;
   Checks      : Natural := 0;

   procedure Fail (Msg : String) is
   begin
      Put_Line ("DIVERGENCE: " & Msg);
      Divergences := Divergences + 1;
   end Fail;

   procedure Fuzz_768 (N : Natural) is
      Seed64 : Byte_Seq (0 .. 63);
      D, Z, M : Bytes_32;
      SK     : K768.MLKEM_Key;
      B_EK   : K768.MLKEM_Encapsulation_Key;
      B_DK   : K768.MLKEM_Decapsulation_Key;
      S_CT, B_CT : K768.Ciphertext;
      S_SS, B_SS, S_SS2, B_SS2 : Bytes_32;
      Bad_CT : K768.Ciphertext;
      Mut_EK : K768.MLKEM_Encapsulation_Key;
      S_Valid, B_Valid : Boolean;
      RC : int;
   begin
      for Iter in 1 .. N loop
         Fill_Rand (Seed64);
         if Iter = 1 then
            Seed64 := (others => 0);
         elsif Iter = 2 then
            Seed64 := (others => 16#FF#);
         end if;
         D := Bytes_32 (Seed64 (0 .. 31));
         Z := Bytes_32 (Seed64 (32 .. 63));

         --  1. KeyGen
         K768.MLKEM_KeyGen (D, Z, SK);
         RC := BSSL_768_KeyGen (Seed64 (0)'Address, B_EK (0)'Address, B_DK (0)'Address);
         Checks := Checks + 1;
         if RC /= 1 or else SK.EK /= B_EK or else SK.DK /= B_DK then
            Fail ("ML-KEM-768 KeyGen mismatch at iter" & Iter'Image);
         end if;

         --  2. EK validation (valid + boundary mutations)
         S_Valid := K768.EK_Valid_For_Encaps (SK.EK);
         B_Valid := BSSL_768_EK_Valid (SK.EK (0)'Address, SK.EK'Length) = 1;
         Checks := Checks + 1;
         if S_Valid /= B_Valid or else not S_Valid then
            Fail ("ML-KEM-768 valid EK check mismatch at iter" & Iter'Image);
         end if;

         --  Mutate specific 12-bit coefficient to boundary values: 3328 (q-1), 3329 (q), 4095
         for Mode in 0 .. 3 loop
            Mut_EK := SK.EK;
            declare
               Idx : constant Natural := Natural (Next_U64 mod 768);
               Val : Unsigned_16;
            begin
               case Mode is
                  when 0 => Val := 3328;  --  q - 1: MUST be valid
                  when 1 => Val := 3329;  --  q: MUST be invalid
                  when 2 => Val := 4095;  --  max 12-bit: MUST be invalid
                  when others =>
                     Fill_Rand (Mut_EK);
                     Val := 0;
               end case;
               if Mode < 3 then
                  Set_Coeff12 (Mut_EK, Idx, Val);
               end if;
               S_Valid := K768.EK_Valid_For_Encaps (Mut_EK);
               B_Valid := BSSL_768_EK_Valid (Mut_EK (0)'Address, Mut_EK'Length) = 1;
               Checks := Checks + 1;
               if S_Valid /= B_Valid then
                  Fail ("ML-KEM-768 EK_Valid mismatch mode=" & Mode'Image & " idx=" & Idx'Image);
               end if;
            end;
         end loop;

         --  3. Deterministic Encaps
         Fill_Rand (M);
         if Iter = 1 then
            M := (others => 0);
         elsif Iter = 2 then
            M := (others => 16#FF#);
         end if;
         K768.MLKEM_Encaps (SK.EK, M, S_SS, S_CT);
         RC := BSSL_768_Encaps (SK.EK (0)'Address, M (0)'Address, B_CT (0)'Address, B_SS (0)'Address);
         Checks := Checks + 1;
         if RC /= 1 or else S_CT /= B_CT or else S_SS /= B_SS then
            Fail ("ML-KEM-768 Encaps mismatch at iter" & Iter'Image);
         end if;

         --  4. Decaps (valid CT)
         K768.MLKEM_Decaps (S_CT, SK.DK, S_SS2);
         RC := BSSL_768_Decap (SK.DK (0)'Address, S_CT (0)'Address, B_SS2 (0)'Address);
         Checks := Checks + 1;
         if RC /= 1 or else S_SS2 /= B_SS2 or else S_SS2 /= S_SS then
            Fail ("ML-KEM-768 valid Decaps mismatch at iter" & Iter'Image);
         end if;

         --  5. Decaps implicit rejection (1-bit flip, random CT, all-zero, all-FF)
         for Mode in 0 .. 2 loop
            case Mode is
               when 0 =>
                  Bad_CT := S_CT;
                  declare
                     Pos : constant I32 := I32 (Next_U64 mod Unsigned_64 (Bad_CT'Length));
                     Bit : constant Byte := Shift_Left (1, Natural (Next_U64 mod 8));
                  begin
                     Bad_CT (Pos) := Bad_CT (Pos) xor Bit;
                  end;
               when 1 =>
                  Fill_Rand (Bad_CT);
               when others =>
                  if Iter mod 2 = 0 then
                     Bad_CT := (others => 0);
                  else
                     Bad_CT := (others => 16#FF#);
                  end if;
            end case;
            K768.MLKEM_Decaps (Bad_CT, SK.DK, S_SS2);
            RC := BSSL_768_Decap (SK.DK (0)'Address, Bad_CT (0)'Address, B_SS2 (0)'Address);
            Checks := Checks + 1;
            if RC /= 1 or else S_SS2 /= B_SS2 then
               Fail ("ML-KEM-768 implicit-reject Decaps mismatch mode=" & Mode'Image & " iter=" & Iter'Image);
            end if;
         end loop;
      end loop;
   end Fuzz_768;

   procedure Fuzz_1024 (N : Natural) is
      Seed64 : Byte_Seq (0 .. 63);
      D, Z, M : Bytes_32;
      SK     : K1024.MLKEM_Key;
      B_EK   : K1024.MLKEM_Encapsulation_Key;
      B_DK   : K1024.MLKEM_Decapsulation_Key;
      S_CT, B_CT : K1024.Ciphertext;
      S_SS, B_SS, S_SS2, B_SS2 : Bytes_32;
      Bad_CT : K1024.Ciphertext;
      Mut_EK : K1024.MLKEM_Encapsulation_Key;
      S_Valid, B_Valid : Boolean;
      RC : int;
   begin
      for Iter in 1 .. N loop
         Fill_Rand (Seed64);
         if Iter = 1 then
            Seed64 := (others => 0);
         elsif Iter = 2 then
            Seed64 := (others => 16#FF#);
         end if;
         D := Bytes_32 (Seed64 (0 .. 31));
         Z := Bytes_32 (Seed64 (32 .. 63));

         --  1. KeyGen
         K1024.MLKEM_KeyGen (D, Z, SK);
         RC := BSSL_1024_KeyGen (Seed64 (0)'Address, B_EK (0)'Address, B_DK (0)'Address);
         Checks := Checks + 1;
         if RC /= 1 or else SK.EK /= B_EK or else SK.DK /= B_DK then
            Fail ("ML-KEM-1024 KeyGen mismatch at iter" & Iter'Image);
         end if;

         --  2. EK validation
         S_Valid := K1024.EK_Valid_For_Encaps (SK.EK);
         B_Valid := BSSL_1024_EK_Valid (SK.EK (0)'Address, SK.EK'Length) = 1;
         Checks := Checks + 1;
         if S_Valid /= B_Valid or else not S_Valid then
            Fail ("ML-KEM-1024 valid EK check mismatch at iter" & Iter'Image);
         end if;

         for Mode in 0 .. 3 loop
            Mut_EK := SK.EK;
            declare
               Idx : constant Natural := Natural (Next_U64 mod 1024);
               Val : Unsigned_16;
            begin
               case Mode is
                  when 0 => Val := 3328;
                  when 1 => Val := 3329;
                  when 2 => Val := 4095;
                  when others =>
                     Fill_Rand (Mut_EK);
                     Val := 0;
               end case;
               if Mode < 3 then
                  Set_Coeff12 (Mut_EK, Idx, Val);
               end if;
               S_Valid := K1024.EK_Valid_For_Encaps (Mut_EK);
               B_Valid := BSSL_1024_EK_Valid (Mut_EK (0)'Address, Mut_EK'Length) = 1;
               Checks := Checks + 1;
               if S_Valid /= B_Valid then
                  Fail ("ML-KEM-1024 EK_Valid mismatch mode=" & Mode'Image & " idx=" & Idx'Image);
               end if;
            end;
         end loop;

         --  3. Deterministic Encaps
         Fill_Rand (M);
         K1024.MLKEM_Encaps (SK.EK, M, S_SS, S_CT);
         RC := BSSL_1024_Encaps (SK.EK (0)'Address, M (0)'Address, B_CT (0)'Address, B_SS (0)'Address);
         Checks := Checks + 1;
         if RC /= 1 or else S_CT /= B_CT or else S_SS /= B_SS then
            Fail ("ML-KEM-1024 Encaps mismatch at iter" & Iter'Image);
         end if;

         --  4. Valid Decaps
         K1024.MLKEM_Decaps (S_CT, SK.DK, S_SS2);
         RC := BSSL_1024_Decap (SK.DK (0)'Address, S_CT (0)'Address, B_SS2 (0)'Address);
         Checks := Checks + 1;
         if RC /= 1 or else S_SS2 /= B_SS2 or else S_SS2 /= S_SS then
            Fail ("ML-KEM-1024 valid Decaps mismatch at iter" & Iter'Image);
         end if;

         --  5. Implicit rejection Decaps
         for Mode in 0 .. 2 loop
            case Mode is
               when 0 =>
                  Bad_CT := S_CT;
                  declare
                     Pos : constant I32 := I32 (Next_U64 mod Unsigned_64 (Bad_CT'Length));
                     Bit : constant Byte := Shift_Left (1, Natural (Next_U64 mod 8));
                  begin
                     Bad_CT (Pos) := Bad_CT (Pos) xor Bit;
                  end;
               when 1 =>
                  Fill_Rand (Bad_CT);
               when others =>
                  if Iter mod 2 = 0 then
                     Bad_CT := (others => 0);
                  else
                     Bad_CT := (others => 16#FF#);
                  end if;
            end case;
            K1024.MLKEM_Decaps (Bad_CT, SK.DK, S_SS2);
            RC := BSSL_1024_Decap (SK.DK (0)'Address, Bad_CT (0)'Address, B_SS2 (0)'Address);
            Checks := Checks + 1;
            if RC /= 1 or else S_SS2 /= B_SS2 then
               Fail ("ML-KEM-1024 implicit-reject Decaps mismatch mode=" & Mode'Image & " iter=" & Iter'Image);
            end if;
         end loop;
      end loop;
   end Fuzz_1024;

begin
   if Ada.Command_Line.Argument_Count >= 1 then
      Rounds := Natural'Value (Ada.Command_Line.Argument (1));
   end if;
   Put_Line ("=== SPARKMLKEM vs BoringSSL differential fuzzer (" & Rounds'Image & " rounds/param) ===");
   Fuzz_768 (Rounds);
   Fuzz_1024 (Rounds);
   Put_Line ("Total checks:" & Checks'Image & ", divergences:" & Divergences'Image);
   if Divergences > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   else
      Put_Line ("=== DIFF FUZZ ML-KEM: PASS ===");
   end if;
end Diff_Fuzz_MLKEM;
