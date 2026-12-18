--  SPDX-License-Identifier: 0BSD

with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Posix_Utils.Time;
with Posix_Utils.Validation;

package body Posix_Utils.SystemD is

   procedure Validate_Unit_Name (Unit : String) is
   begin
      if Unit'Length = 0 or else Unit'Length > 256 then
         raise Invalid_Argument with "Invalid systemd unit name length";
      end if;
      if Unit (Unit'First) = '-' then
         raise Invalid_Argument with "Unit name cannot start with '-'";
      end if;
      for C of Unit loop
         if not (C in 'a' .. 'z' or else C in 'A' .. 'Z' or else C in '0' .. '9'
                 or else C in '-' | '_' | '.' | '@' | '\')
         then
            raise Invalid_Argument with "Invalid character in systemd unit name: '" & Unit & "'";
         end if;
      end loop;
   end Validate_Unit_Name;

   procedure Run_Tool
     (Tool     : String;
      Args     : Process.Argument_List;
      Use_Sudo : Boolean)
   is
      Full_Args : Process.Argument_List;
      Result    : Process.Command_Result;
   begin
      if Use_Sudo then
         Full_Args.Append (Tool);
         for A of Args loop
            Full_Args.Append (A);
         end loop;
         Result := Process.Spawn ("sudo", Full_Args);
      else
         Result := Process.Spawn (Tool, Args);
      end if;

      if not Process.Succeeded (Result) then
         declare
            Err : constant String :=
              Ada.Strings.Fixed.Trim
                (Ada.Strings.Unbounded.To_String (Result.Stderr), Ada.Strings.Both);
         begin
            raise SystemD_Error
              with Tool & " failed with exit code" & Integer'Image (Result.Exit_Code) &
              (if Err'Length > 0 then ": " & Err else "");
         end;
      end if;
   end Run_Tool;

   procedure Run_Systemctl
     (Verb     : String;
      Unit     : String;
      Use_Sudo : Boolean)
   is
      Args : Process.Argument_List;
   begin
      Validate_Unit_Name (Unit);
      Args.Append (Verb);
      Args.Append (Unit);
      Run_Tool ("systemctl", Args, Use_Sudo);
   end Run_Systemctl;

   procedure Start_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root) is
   begin
      Run_Systemctl ("start", Unit, Use_Sudo);
   end Start_Unit;

   procedure Stop_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root) is
   begin
      Run_Systemctl ("stop", Unit, Use_Sudo);
   end Stop_Unit;

   procedure Restart_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root) is
   begin
      Run_Systemctl ("restart", Unit, Use_Sudo);
   end Restart_Unit;

   procedure Reload_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root) is
   begin
      Run_Systemctl ("reload", Unit, Use_Sudo);
   end Reload_Unit;

   procedure Enable_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root) is
   begin
      Run_Systemctl ("enable", Unit, Use_Sudo);
   end Enable_Unit;

   procedure Disable_Unit (Unit : String; Use_Sudo : Boolean := not Process.Is_Root) is
   begin
      Run_Systemctl ("disable", Unit, Use_Sudo);
   end Disable_Unit;

   function Is_Unit_Active (Unit : String) return Boolean is
      Args : Process.Argument_List;
      Res  : Process.Command_Result;
   begin
      Validate_Unit_Name (Unit);
      Args.Append ("is-active");
      Args.Append ("--quiet");
      Args.Append (Unit);
      Res := Process.Spawn ("systemctl", Args);
      return Process.Succeeded (Res);
   end Is_Unit_Active;

   procedure Set_Hostname (Hostname : String; Use_Sudo : Boolean := not Process.Is_Root) is
      Args : Process.Argument_List;
   begin
      if not Validation.Is_Valid_Hostname (Hostname) then
         raise Invalid_Argument with "Invalid hostname: '" & Hostname & "'";
      end if;
      Args.Append ("set-hostname");
      Args.Append (Hostname);
      Run_Tool ("hostnamectl", Args, Use_Sudo);
   end Set_Hostname;

   procedure Set_Timezone (Timezone : String; Use_Sudo : Boolean := not Process.Is_Root) is
      Args : Process.Argument_List;
   begin
      if not Validation.Is_Valid_Timezone (Timezone, Check_Exists => True) then
         raise Invalid_Timezone with "Invalid timezone: '" & Timezone & "'";
      end if;
      Args.Append ("set-timezone");
      Args.Append (Timezone);
      Run_Tool ("timedatectl", Args, Use_Sudo);
      Time.Tzset;
   end Set_Timezone;

   procedure Set_NTP (Enabled : Boolean; Use_Sudo : Boolean := not Process.Is_Root) is
      Args : Process.Argument_List;
   begin
      Args.Append ("set-ntp");
      Args.Append (if Enabled then "true" else "false");
      Run_Tool ("timedatectl", Args, Use_Sudo);
   end Set_NTP;

   function Is_Valid_Timestamp (S : String) return Boolean is
      function Is_Digits (From : Positive; Count : Positive) return Boolean is
      begin
         for I in From .. From + Count - 1 loop
            if S (I) not in '0' .. '9' then
               return False;
            end if;
         end loop;
         return True;
      end Is_Digits;

      F : constant Positive := S'First;
   begin
      if S'Length /= 10 and then S'Length /= 19 then
         return False;
      end if;

      if not (Is_Digits (F, 4) and then S (F + 4) = '-'
              and then Is_Digits (F + 5, 2) and then S (F + 7) = '-'
              and then Is_Digits (F + 8, 2))
      then
         return False;
      end if;

      if S'Length = 19 then
         if not (S (F + 10) = ' '
                 and then Is_Digits (F + 11, 2) and then S (F + 13) = ':'
                 and then Is_Digits (F + 14, 2) and then S (F + 16) = ':'
                 and then Is_Digits (F + 17, 2))
         then
            return False;
         end if;
      end if;

      return True;
   end Is_Valid_Timestamp;

   procedure Set_Time (Timestamp : String; Use_Sudo : Boolean := not Process.Is_Root) is
      Args : Process.Argument_List;
   begin
      if not Is_Valid_Timestamp (Timestamp) then
         raise Invalid_Argument
           with "Timestamp must match YYYY-MM-DD[ HH:MM:SS]: '" & Timestamp & "'";
      end if;
      Args.Append ("set-time");
      Args.Append (Timestamp);
      Run_Tool ("timedatectl", Args, Use_Sudo);
   end Set_Time;

end Posix_Utils.SystemD;
