--  Stack-residue scan for ML-DSA-65 key generation and signing.
--  Mirrors sparkmlkem/tests/residue/residue_scan.adb: paints 256 KB of
--  stack below the harness, runs each primitive at depth, then scans for
--  any 8-byte window of secret inputs or derived secret key material.
--  Fails if any fragment remains OR if the planted negative control is missed.

with Ada.Text_IO;             use Ada.Text_IO;
with Ada.Command_Line;
with System;
with System.Storage_Elements; use System.Storage_Elements;
with Interfaces;              use Interfaces;
with MLDSA;                   use MLDSA;
with MLDSA.ML_DSA_65;         use MLDSA.ML_DSA_65;

procedure Residue_Scan is
   Scan_Bytes : constant := 262_144;   --  256 KB below the harness
   Skip       : constant := 512;
   Window     : constant := 8;
   Paint_Byte : constant Byte := 16#A5#;
   Total_Hits : Natural := 0;
   Ctl_Found  : Natural := 0;
   Ctl_Want   : Natural := 0;
   Sink       : Byte := 0;

   type Needle_Ref is access constant Byte_Seq;
   type Needle_Set is array (Positive range <>) of Needle_Ref;
   type Needle_Result is record
      Windows, Found : Natural := 0;
      Lo, Hi         : Natural := 0;
   end record;
   type Result_Set is array (1 .. 8) of Needle_Result;

   Seed : Unsigned_64 := 16#9E37_79B9_7F4A_7C15#;
   function Rand (Len : N32) return Byte_Seq is
      R : Byte_Seq (0 .. Len - 1);
   begin
      for I in R'Range loop
         Seed := Seed xor Shift_Left (Seed, 13);
         Seed := Seed xor Shift_Right (Seed, 7);
         Seed := Seed xor Shift_Left (Seed, 17);
         R (I) := Byte (Seed and 255);
      end loop;
      return R;
   end Rand;

   procedure Paint is
      Buf : Byte_Seq (0 .. Scan_Bytes - 1) := [others => Paint_Byte];
      pragma Volatile (Buf);
   begin
      Sink := Sink xor Buf (Scan_Bytes - 1);
   end Paint;

   procedure Scan
     (Marker  : System.Address;
      Needles : Needle_Set;
      Res     : out Result_Set;
      Touched : out Natural)
   is
      Base   : constant System.Address :=
        To_Address (To_Integer (Marker) - Skip - Scan_Bytes);
      Region : Byte_Seq (0 .. Scan_Bytes - 1) with Import, Address => Base;
   begin
      Res := [others => <>];
      Touched := 0;
      for I in Region'Range loop
         if Region (I) /= Paint_Byte then
            Touched := Touched + 1;
         end if;
      end loop;
      for N in Needles'Range loop
         for S in Needles (N).all'First .. Needles (N).all'Last - Window + 1 loop
            Res (N).Windows := Res (N).Windows + 1;
            for I in Region'First .. Region'Last - Window + 1 loop
               if Region (I .. I + Window - 1) = Needles (N).all (S .. S + Window - 1) then
                  declare
                     Off : constant Natural := Natural (Scan_Bytes - 1 - I) + Skip;
                  begin
                     if Res (N).Found = 0 then
                        Res (N).Lo := Off; Res (N).Hi := Off;
                     else
                        Res (N).Lo := Natural'Min (Res (N).Lo, Off);
                        Res (N).Hi := Natural'Max (Res (N).Hi, Off);
                     end if;
                     Res (N).Found := Res (N).Found + 1;
                  end;
                  exit;
               end if;
            end loop;
         end loop;
      end loop;
   end Scan;

   procedure Deep (Op : access procedure) is
      Spacer : Byte_Seq (0 .. 4095) := [others => 0];
      pragma Volatile (Spacer);
   begin
      Op.all;
      Sink := Sink xor Spacer (0);
   end Deep;

   procedure Run
     (Name       : String;
      Op         : access procedure;
      Needles    : Needle_Set;
      Names      : String;
      Is_Control : Boolean := False)
   is
      Marker  : Byte := 0;
      pragma Volatile (Marker);
      Res     : Result_Set;
      Touched : Natural;
      Hits    : Natural := 0;
   begin
      Paint;
      Deep (Op);
      Scan (Marker'Address, Needles, Res, Touched);
      for N in Needles'Range loop
         Hits := Hits + Res (N).Found;
      end loop;
      Put_Line (Name & ": stack used" & Touched'Image & " B, residue fragments:"
                & Hits'Image & "   [" & Names & "]");
      for N in Needles'Range loop
         if Res (N).Found > 0 then
            Put_Line ("    needle" & N'Image & ":" & Res (N).Found'Image & " of"
                      & Res (N).Windows'Image & " windows found," & Res (N).Lo'Image
                      & " .." & Res (N).Hi'Image & " bytes below the harness frame");
         end if;
      end loop;
      if Is_Control then
         Ctl_Found := Hits;
         Ctl_Want  := Res (1).Windows;
      else
         Total_Hits := Total_Hits + Hits;
      end if;
   end Run;

   Xi  : constant Bytes_32 := Bytes_32 (Rand (32));
   Rnd : constant Bytes_32 := Bytes_32 (Rand (32));
   Msg : constant Byte_Seq (0 .. 63) := Rand (64);

   Xi_N  : aliased constant Byte_Seq := Byte_Seq (Xi);
   Rnd_N : aliased constant Byte_Seq := Byte_Seq (Rnd);

   function Make_Key return MLDSA_Key is
      K : MLDSA_Key;
   begin
      KeyGen_Internal (Xi, K.PK, K.SK);
      return K;
   end Make_Key;

   Key     : constant MLDSA_Key := Make_Key;
   PK_Out  : Public_Key;
   SK_Out  : Secret_Key;
   Sig_Out : Signature;
   Sig_OK  : Boolean := False;

   --  Secret parts of SK: K (bytes 32..63), s1/s2 (bytes 128..1535), t0 (1536..4031)
   SK_Key_K : aliased constant Byte_Seq := Key.SK (32 .. 63);
   SK_S1    : aliased constant Byte_Seq := Key.SK (128 .. 767);
   SK_T0    : aliased constant Byte_Seq := Key.SK (1536 .. 2047);

   Ctl_Secret : aliased constant Byte_Seq := Rand (32);
   procedure Case_Control is
      Local : Byte_Seq (0 .. 31) := Ctl_Secret;
      pragma Volatile (Local);
   begin
      Sink := Sink xor Local (5);
   end Case_Control;

   procedure Case_KeyGen is
   begin
      KeyGen_Internal (Xi, PK_Out, SK_Out);
   end Case_KeyGen;

   procedure Case_Sign is
   begin
      Sign (Key.SK, Msg, Empty_Context, Rnd, Sig_Out, Sig_OK);
   end Case_Sign;

begin
   Put_Line ("=== stack residue scan (ML-DSA-65):" & Integer'Image (Scan_Bytes / 1024)
             & " KB region, 8-byte fragments, random needles ===");
   Run ("negative control ", Case_Control'Access, [1 => Ctl_Secret'Access],
        "1=leaked copy; MUST be found", Is_Control => True);
   Run ("ML-DSA-65 keygen ", Case_KeyGen'Access,
        [Xi_N'Access, SK_Key_K'Access, SK_S1'Access, SK_T0'Access],
        "1=xi 2=K 3=s1 4=t0");
   Run ("ML-DSA-65 sign   ", Case_Sign'Access,
        [Rnd_N'Access, SK_Key_K'Access, SK_S1'Access, SK_T0'Access],
        "1=rnd 2=K 3=s1 4=t0");
   Put_Line ("=== residue fragments in the primitives:" & Total_Hits'Image
             & "; control found" & Ctl_Found'Image & " of" & Ctl_Want'Image
             & "  (sig valid:" & Boolean'Image (Sig_OK and then Verify (Key.PK, Msg, Empty_Context, Sig_Out))
             & ", sink" & Sink'Image & ")");
   if Ctl_Found /= Ctl_Want or Ctl_Want = 0 then
      Put_Line ("=== residue scan: FAIL (control did not light up)");
      Ada.Command_Line.Set_Exit_Status (1);
   elsif Total_Hits > 0 then
      Put_Line ("=== residue scan: FAIL");
      Ada.Command_Line.Set_Exit_Status (1);
   else
      Put_Line ("=== residue scan: PASS");
      Ada.Command_Line.Set_Exit_Status (0);
   end if;
end Residue_Scan;
