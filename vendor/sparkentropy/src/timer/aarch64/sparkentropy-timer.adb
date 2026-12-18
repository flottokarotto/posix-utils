--  Timer implementation for AArch64.

with System.Machine_Code; use System.Machine_Code;

package body SPARKEntropy.Timer with
   SPARK_Mode => Off
is

   function Read_Timestamp return U64 is
      Counter : U64;
   begin
      --  isb; mrs cntvct_el0; isb: serialize pipeline before and after reading
      --  virtual counter so out-of-order execution cannot reorder across it.
      Asm ("isb" & ASCII.LF & ASCII.HT
           & "mrs %0, cntvct_el0" & ASCII.LF & ASCII.HT
           & "isb",
           Outputs  => U64'Asm_Output ("=r", Counter),
           Clobber  => "memory",
           Volatile => True);
      return Counter;
   end Read_Timestamp;

end SPARKEntropy.Timer;
