with Ada.Text_IO; use Ada.Text_IO;
with Ada.Numerics.Elementary_Functions; use Ada.Numerics.Elementary_Functions;
with Ada.Command_Line;
with Interfaces;  use Interfaces;
with System.Machine_Code; use System.Machine_Code;

package body Dudect_Helpers is

   function Rdtsc return Unsigned_64 is
      Lo, Hi : Unsigned_32;
   begin
      Asm ("rdtsc",
           Outputs => [Unsigned_32'Asm_Output ("=a", Lo),
                       Unsigned_32'Asm_Output ("=d", Hi)],
           Volatile => True);
      return Shift_Left (Unsigned_64 (Hi), 32) or Unsigned_64 (Lo);
   end Rdtsc;

   procedure Time_Test
     (Name      : String;
      Prepare   : not null access procedure (Second : Boolean);
      Subject   : not null access procedure;
      N         : Positive := 2_000;
      Threshold : Float := 4.5)
   is
      type Sample_Array is array (Positive range <>) of Unsigned_64;
      subtype Samples is Sample_Array (1 .. N);
      T : array (Boolean) of Samples;
      Warmup : constant := 200;
      Rng : Unsigned_64 := 16#9E37_79B9_7F4A_7C15#;

      procedure Measure (Second : Boolean; Cycles : out Unsigned_64) is
         Pre, Post : Unsigned_64;
      begin
         Prepare (Second);
         Pre := Rdtsc;
         Subject.all;
         Post := Rdtsc;
         Cycles := Post - Pre;
      end Measure;

      function Trimmed_Stats (S : Sample_Array; Mean, Var : out Float) return Natural is
         Drop   : constant Natural := Natural (Float (S'Length) * 0.05);
         Sorted : Sample_Array := S;
         Sum    : Long_Float := 0.0;
         Sq     : Long_Float := 0.0;
         M      : Long_Float;
         Cnt    : Natural;
      begin
         for Pass in 1 .. Drop loop
            for I in Sorted'First .. Sorted'Last - Pass loop
               if Sorted (I) > Sorted (I + 1) then
                  declare
                     Tmp : constant Unsigned_64 := Sorted (I);
                  begin
                     Sorted (I) := Sorted (I + 1);
                     Sorted (I + 1) := Tmp;
                  end;
               end if;
            end loop;
         end loop;
         Cnt := Sorted'Length - Drop;
         for I in Sorted'First .. Sorted'First + Cnt - 1 loop
            Sum := Sum + Long_Float (Sorted (I));
         end loop;
         M := Sum / Long_Float (Cnt);
         for I in Sorted'First .. Sorted'First + Cnt - 1 loop
            Sq := Sq + (Long_Float (Sorted (I)) - M) ** 2;
         end loop;
         Mean := Float (M);
         Var := Float (Sq / Long_Float (Cnt - 1));
         return Cnt;
      end Trimmed_Stats;

      M0, M1, V0, V1 : Float;
      N0, N1 : Natural;
      T_Stat : Float;
   begin
      for I in 1 .. Warmup loop
         Prepare (False);
         Subject.all;
         Prepare (True);
         Subject.all;
      end loop;

      for I in 1 .. N loop
         Rng := Rng xor Shift_Left (Rng, 13);
         Rng := Rng xor Shift_Right (Rng, 7);
         Rng := Rng xor Shift_Left (Rng, 17);
         declare
            First_Is_Second : constant Boolean := (Rng and 1) = 1;
         begin
            for Slot in Boolean loop
               declare
                  Class : constant Boolean := First_Is_Second xor Slot;
               begin
                  Measure (Class, T (Class) (I));
               end;
            end loop;
         end;
      end loop;

      N0 := Trimmed_Stats (T (False), M0, V0);
      N1 := Trimmed_Stats (T (True), M1, V1);
      T_Stat := abs (M0 - M1) / Sqrt (V0 / Float (N0) + V1 / Float (N1));

      Put_Line (Name & ":");
      Put_Line ("  class0 mean =" & M0'Image & "  n =" & N0'Image);
      Put_Line ("  class1 mean =" & M1'Image & "  n =" & N1'Image);
      Put_Line ("  Welch's t   =" & T_Stat'Image & "  (threshold =" & Threshold'Image & ")");
      if T_Stat > Threshold then
         Put_Line ("  *** TIMING DEPENDS ON SECRET INPUT ***");
         Ada.Command_Line.Set_Exit_Status (1);
      else
         Put_Line ("  PASS — timing independent of secret (within noise)");
      end if;
   end Time_Test;

end Dudect_Helpers;
