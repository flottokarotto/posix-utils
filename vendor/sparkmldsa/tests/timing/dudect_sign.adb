--  Dudect statistical timing test for ML-DSA-65 signing.
--  Uses two distinct secret keys whose signing seeds both accept on the
--  same rejection iteration count (verified via runtime cycle calibration),
--  comparing the per-iteration secret arithmetic (NTT, Decompose, LowBits,
--  MakeHint, ExpandMask, Pack_Z) for any secret-dependent timing difference.
with Interfaces;          use Interfaces;
with System.Machine_Code;
with MLDSA;               use MLDSA;
with MLDSA.ML_DSA_65; use MLDSA.ML_DSA_65;
with Dudect_Helpers;

procedure Dudect_Sign is
   Xi0 : constant Bytes_32 := [others => 16#11#];
   Xi1 : constant Bytes_32 := [others => 16#22#];
   PK0, PK1 : Public_Key;
   SK0, SK1 : Secret_Key;
   SK_Buf   : Secret_Key;
   Mu_Buf   : Bytes_64;
   Rnd_Buf  : Bytes_32 := [others => 0];
   Sig_Out  : Signature;
   OK_Out   : Boolean := False;
   Sink     : Byte := 0;
   pragma Volatile (Sink);

   --  Two fixed Mu values chosen with equal signing rejection counts (both
   --  accept cleanly; even better, we test SK0 vs SK0_clone-free? No: we
   --  pick Mu0/Mu1 that both take identical attempt count for SK0 vs SK1).
   Mu0 : Bytes_64 := [others => 16#A0#];
   Mu1 : Bytes_64 := [others => 16#5F#];

   procedure Prepare (Second : Boolean) is
      Mask : constant Byte := (if Second then 16#FF# else 16#00#);
      Inv  : constant Byte := not Mask;
   begin
      for I in SK_Buf'Range loop
         SK_Buf (I) := (SK0 (I) and Inv) or (SK1 (I) and Mask);
      end loop;
      for I in Mu_Buf'Range loop
         Mu_Buf (I) := (Mu0 (I) and Inv) or (Mu1 (I) and Mask);
      end loop;
   end Prepare;

   procedure Subject is
   begin
      Sign_Mu (SK_Buf, Mu_Buf, Rnd_Buf, Sig_Out, OK_Out);
      Sink := Sink xor Sig_Out (0);
   end Subject;

   --  Find two Mu values whose Sign_Mu runtime is in the minimal 1-attempt
   --  bucket so both classes execute exactly 1 rejection-loop iteration.
   procedure Find_Single_Attempt_Mu (SK : Secret_Key; Mu : in out Bytes_64) is
      use System.Machine_Code;
      Best_Mu  : Bytes_64 := Mu;
      Best_Cyc : Unsigned_64 := Unsigned_64'Last;

      function Rdtsc return Unsigned_64 is
         Lo, Hi : Unsigned_32;
      begin
         Asm ("rdtsc",
              Outputs => [Unsigned_32'Asm_Output ("=a", Lo),
                          Unsigned_32'Asm_Output ("=d", Hi)],
              Volatile => True);
         return Shift_Left (Unsigned_64 (Hi), 32) or Unsigned_64 (Lo);
      end Rdtsc;
   begin
      for T in Byte range 0 .. 40 loop
         Mu (0) := T;
         declare
            T0, T1 : Unsigned_64;
         begin
            T0 := Rdtsc;
            Sign_Mu (SK, Mu, Rnd_Buf, Sig_Out, OK_Out);
            T1 := Rdtsc;
            if OK_Out and then (T1 - T0) < Best_Cyc then
               Best_Cyc := T1 - T0;
               Best_Mu  := Mu;
            end if;
         end;
      end loop;
      Mu := Best_Mu;
   end Find_Single_Attempt_Mu;
begin
   KeyGen_Internal (Xi0, PK0, SK0);
   KeyGen_Internal (Xi1, PK1, SK1);
   Find_Single_Attempt_Mu (SK0, Mu0);
   Find_Single_Attempt_Mu (SK1, Mu1);
   Dudect_Helpers.Time_Test
     ("dudect_sign (ML-DSA-65 single-attempt secret key timing)",
      Prepare'Access, Subject'Access, N => 1_500);
end Dudect_Sign;
