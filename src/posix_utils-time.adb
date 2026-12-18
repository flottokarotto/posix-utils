--  SPDX-License-Identifier: 0BSD

with Ada.Calendar.Conversions;
with Interfaces;
with Interfaces.C;
with Posix_Utils.Errno;

package body Posix_Utils.Time is

   use type GNAT.C_Time.nsec_t;
   use type Interfaces.C.int;
   use type Interfaces.C.long_long;

   function C_Adjust_Clock
     (Offset_Sec    : Interfaces.Integer_64;
      Offset_Nsec   : Interfaces.Integer_64;
      Max_Slew_Sec  : Interfaces.Integer_64;
      Max_Slew_Nsec : Interfaces.Integer_64;
      Was_Stepped   : out Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_adjust_clock";

   function C_Set_Clock
     (Target_Sec    : Interfaces.Integer_64;
      Target_Nsec   : Interfaces.Integer_64;
      Max_Slew_Sec  : Interfaces.Integer_64;
      Max_Slew_Nsec : Interfaces.Integer_64;
      Was_Stepped   : out Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_set_clock";

   function C_Remaining_Slew
     (Sec_Out  : out Interfaces.Integer_64;
      Usec_Out : out Interfaces.Integer_64) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_remaining_slew";

   function Select_Mode (Offset : Duration; Max_Slew : Duration) return Adjustment_Mode is
   begin
      if Max_Slew < 0.0 then
         raise Invalid_Argument with "Max_Slew cannot be negative";
      end if;

      if abs Offset <= Max_Slew then
         return Slewed;
      else
         return Stepped;
      end if;
   end Select_Mode;

   function Adjust_Clock (Offset : Duration; Max_Slew : Duration) return Adjustment_Mode is
      Off_TS      : GNAT.C_Time.timespec;
      Max_TS      : GNAT.C_Time.timespec;
      Was_Stepped : Interfaces.C.int := 0;
   begin
      if Max_Slew < 0.0 then
         raise Invalid_Argument with "Max_Slew cannot be negative";
      end if;

      Off_TS := GNAT.C_Time.To_Timespec (Offset);
      Max_TS := GNAT.C_Time.To_Timespec (Max_Slew);

      if C_Adjust_Clock
           (Offset_Sec    => Interfaces.Integer_64 (Off_TS.tv_sec),
            Offset_Nsec   => Interfaces.Integer_64 (Off_TS.tv_nsec),
            Max_Slew_Sec  => Interfaces.Integer_64 (Max_TS.tv_sec),
            Max_Slew_Nsec => Interfaces.Integer_64 (Max_TS.tv_nsec),
            Was_Stepped   => Was_Stepped) /= 0
      then
         raise Time_Error with Errno.Format_Error ("Adjust_Clock failed");
      end if;

      return (if Was_Stepped /= 0 then Stepped else Slewed);
   end Adjust_Clock;

   procedure Adjust_Clock (Offset : Duration; Max_Slew : Duration) is
      Ignored : constant Adjustment_Mode := Adjust_Clock (Offset, Max_Slew);
      pragma Unreferenced (Ignored);
   begin
      null;
   end Adjust_Clock;

   function Set_Clock (Target : GNAT.C_Time.timespec; Max_Slew : Duration) return Adjustment_Mode is
      Max_TS      : GNAT.C_Time.timespec;
      Was_Stepped : Interfaces.C.int := 0;
   begin
      if Max_Slew < 0.0 then
         raise Invalid_Argument with "Max_Slew cannot be negative";
      end if;
      if Target.tv_nsec < 0 or else Target.tv_nsec >= 1_000_000_000 then
         raise Invalid_Argument with "Target.tv_nsec must be in 0 .. 999_999_999";
      end if;

      Max_TS := GNAT.C_Time.To_Timespec (Max_Slew);

      if C_Set_Clock
           (Target_Sec    => Interfaces.Integer_64 (Target.tv_sec),
            Target_Nsec   => Interfaces.Integer_64 (Target.tv_nsec),
            Max_Slew_Sec  => Interfaces.Integer_64 (Max_TS.tv_sec),
            Max_Slew_Nsec => Interfaces.Integer_64 (Max_TS.tv_nsec),
            Was_Stepped   => Was_Stepped) /= 0
      then
         raise Time_Error with Errno.Format_Error ("Set_Clock failed");
      end if;

      return (if Was_Stepped /= 0 then Stepped else Slewed);
   end Set_Clock;

   procedure Set_Clock (Target : GNAT.C_Time.timespec; Max_Slew : Duration) is
      Ignored : constant Adjustment_Mode := Set_Clock (Target, Max_Slew);
      pragma Unreferenced (Ignored);
   begin
      null;
   end Set_Clock;

   function Set_Clock (Target : Ada.Calendar.Time; Max_Slew : Duration) return Adjustment_Mode is
      Nano : constant Interfaces.C.long_long :=
        Ada.Calendar.Conversions.To_Unix_Nano_Time (Target);
      Nsec : constant Interfaces.C.long_long := Nano mod 1_000_000_000;
      Sec  : constant Interfaces.C.long_long := (Nano - Nsec) / 1_000_000_000;
      TS   : constant GNAT.C_Time.timespec :=
        (tv_sec  => GNAT.C_Time.time_t (Sec),
         tv_nsec => GNAT.C_Time.nsec_t (Nsec));
   begin
      return Set_Clock (TS, Max_Slew);
   end Set_Clock;

   procedure Set_Clock (Target : Ada.Calendar.Time; Max_Slew : Duration) is
      Ignored : constant Adjustment_Mode := Set_Clock (Target, Max_Slew);
      pragma Unreferenced (Ignored);
   begin
      null;
   end Set_Clock;

   function Remaining_Slew return Duration is
      Sec  : Interfaces.Integer_64 := 0;
      Usec : Interfaces.Integer_64 := 0;
   begin
      if C_Remaining_Slew (Sec, Usec) /= 0 then
         raise Time_Error with Errno.Format_Error ("adjtime query failed");
      end if;

      return GNAT.C_Time.To_Duration
        (GNAT.C_Time.timeval'
           (tv_sec  => GNAT.C_Time.time_t (Sec),
            tv_usec => GNAT.C_Time.usec_t (Usec)));
   end Remaining_Slew;

end Posix_Utils.Time;
