--  Timer implementation for x86/x86_64.

with System.Machine_Code; use System.Machine_Code;

package body SPARKEntropy.Timer with
   SPARK_Mode => Off
is

   function Read_Timestamp return U64 is
      Lo, Hi : Unsigned_32;
   begin
      --  lfence; rdtsc; lfence: serialize both before and after reading TSC so
      --  out-of-order execution cannot hoist/sink instructions across the
      --  timestamp boundary (Intel SDM Vol. 2B, ENT-M1 / L3).
      Asm ("lfence" & ASCII.LF & ASCII.HT & "rdtsc" & ASCII.LF & ASCII.HT & "lfence",
           Outputs  => (Unsigned_32'Asm_Output ("=a", Lo),
                        Unsigned_32'Asm_Output ("=d", Hi)),
           Clobber  => "memory",
           Volatile => True);
      return Shift_Left (U64 (Hi), 32) or U64 (Lo);
   end Read_Timestamp;

end SPARKEntropy.Timer;
