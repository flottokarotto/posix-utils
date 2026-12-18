--  SPDX-License-Identifier: 0BSD

with Ada.Calendar;
with GNAT.C_Time;

--  Timezone refresh and smooth/stepped system clock adjustment (adjtime / clock_settime).
--  Note: Use GNAT.C_Time for timeval/timespec types and Duration conversions,
--  Ada.Calendar.Clock for realtime wall clock, and Ada.Real_Time.Clock for monotonic clock.
package Posix_Utils.Time is

   Time_Error : exception;

   type Adjustment_Mode is (Slewed, Stepped);

   procedure Tzset
     with Import, Convention => C, External_Name => "tzset";

   --  Adjusts the system clock by Offset:
   --  - If |Offset| <= Max_Slew, slews smoothly via adjtime(3) without a jump (returns Slewed).
   --  - If |Offset| > Max_Slew, steps immediately via clock_settime(CLOCK_REALTIME) (returns Stepped).
   --  Raises Invalid_Argument if Max_Slew < 0.0, and Time_Error if the OS call fails.
   function Adjust_Clock (Offset : Duration; Max_Slew : Duration) return Adjustment_Mode;
   procedure Adjust_Clock (Offset : Duration; Max_Slew : Duration);

   --  Sets the system clock to Target:
   --  Computes Offset = Target - CLOCK_REALTIME; slews via adjtime(3) if |Offset| <= Max_Slew,
   --  otherwise steps directly to Target via clock_settime(CLOCK_REALTIME).
   function Set_Clock (Target : GNAT.C_Time.timespec; Max_Slew : Duration) return Adjustment_Mode;
   procedure Set_Clock (Target : GNAT.C_Time.timespec; Max_Slew : Duration);

   function Set_Clock (Target : Ada.Calendar.Time; Max_Slew : Duration) return Adjustment_Mode;
   procedure Set_Clock (Target : Ada.Calendar.Time; Max_Slew : Duration);

   --  Queries the remaining unapplied slew delta currently pending in the kernel via adjtime(NULL, &old).
   function Remaining_Slew return Duration;

   --  Pure helper returning Slewed if |Offset| <= Max_Slew, else Stepped.
   function Select_Mode (Offset : Duration; Max_Slew : Duration) return Adjustment_Mode;

end Posix_Utils.Time;
