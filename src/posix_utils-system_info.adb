--  SPDX-License-Identifier: 0BSD

with Ada.IO_Exceptions;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Interfaces.C;
with Posix_Utils.Errno;

package body Posix_Utils.System_Info is

   use type Interfaces.C.int;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;

   type C_Loads_Array is array (1 .. 3) of Interfaces.Unsigned_64
     with Convention => C;

   type C_Sysinfo_T is record
      Uptime     : Interfaces.Integer_64;
      Loads      : C_Loads_Array;
      Total_RAM  : Interfaces.Unsigned_64;
      Free_RAM   : Interfaces.Unsigned_64;
      Shared_RAM : Interfaces.Unsigned_64;
      Buffer_RAM : Interfaces.Unsigned_64;
      Total_Swap : Interfaces.Unsigned_64;
      Free_Swap  : Interfaces.Unsigned_64;
      Procs      : Interfaces.Unsigned_32;
      Total_High : Interfaces.Unsigned_64;
      Free_High  : Interfaces.Unsigned_64;
      Mem_Unit   : Interfaces.Unsigned_32;
      Load_Shift : Interfaces.Unsigned_32;
   end record
     with Convention => C;

   function C_Sysinfo (Out_Info : out C_Sysinfo_T) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_sysinfo";

   function Get_Sys_Info return Sys_Info is
      Raw : C_Sysinfo_T;
   begin
      if C_Sysinfo (Raw) /= 0 then
         raise System_Info_Error with Errno.Format_Error ("sysinfo() failed");
      end if;

      declare
         Unit  : constant Interfaces.Unsigned_64 :=
           (if Raw.Mem_Unit = 0 then 1 else Interfaces.Unsigned_64 (Raw.Mem_Unit));
         Scale : constant Float := Float (Interfaces.Shift_Left (Interfaces.Unsigned_64'(1), Natural (Raw.Load_Shift)));
      begin
         return
           (Uptime_Seconds   => Raw.Uptime,
            Loads            =>
              (Load_1m  => Float (Raw.Loads (1)) / Scale,
               Load_5m  => Float (Raw.Loads (2)) / Scale,
               Load_15m => Float (Raw.Loads (3)) / Scale),
            Total_RAM_Bytes  => Raw.Total_RAM * Unit,
            Free_RAM_Bytes   => Raw.Free_RAM * Unit,
            Shared_RAM_Bytes => Raw.Shared_RAM * Unit,
            Buffer_RAM_Bytes => Raw.Buffer_RAM * Unit,
            Total_Swap_Bytes => Raw.Total_Swap * Unit,
            Free_Swap_Bytes  => Raw.Free_Swap * Unit,
            Process_Count    => Natural (Raw.Procs));
      end;
   end Get_Sys_Info;

   function Parse_Meminfo_Value (Raw_Val : String) return Interfaces.Unsigned_64 is
      Trimmed : constant String := Ada.Strings.Fixed.Trim (Raw_Val, Ada.Strings.Both);
      Sp      : constant Natural := Ada.Strings.Fixed.Index (Trimmed, " ");
      Num_Str : constant String :=
        (if Sp > Trimmed'First then Trimmed (Trimmed'First .. Sp - 1) else Trimmed);
      Unit_Str : constant String :=
        (if Sp >= Trimmed'First and then Sp < Trimmed'Last
         then Ada.Strings.Fixed.Trim (Trimmed (Sp + 1 .. Trimmed'Last), Ada.Strings.Both)
         else "");
      Value   : constant Interfaces.Unsigned_64 := Interfaces.Unsigned_64'Value (Num_Str);
   begin
      if Unit_Str = "kB" or else Unit_Str = "KB" then
         return Value * 1024;
      elsif Unit_Str = "mB" or else Unit_Str = "MB" then
         return Value * 1024 * 1024;
      else
         return Value;
      end if;
   end Parse_Meminfo_Value;

   function Get_Mem_Info (Path : String := "/proc/meminfo") return Mem_Info is
      File            : Ada.Text_IO.File_Type;
      Result          : Mem_Info;
      Found_Total     : Boolean := False;
      Found_Free      : Boolean := False;
      Found_Available : Boolean := False;
   begin
      begin
         Ada.Text_IO.Open (File => File, Mode => Ada.Text_IO.In_File, Name => Path);
      exception
         when Ada.IO_Exceptions.Name_Error =>
            raise System_Info_Error with "Meminfo file not found: '" & Path & "'";
      end;

      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line  : constant String := Ada.Text_IO.Get_Line (File);
            Colon : constant Natural := Ada.Strings.Fixed.Index (Line, ":");
         begin
            if Colon > Line'First and then Colon < Line'Last then
               declare
                  Key : constant String := Line (Line'First .. Colon - 1);
                  Val : constant String := Line (Colon + 1 .. Line'Last);
               begin
                  if Key = "MemTotal" then
                     Result.Total_Bytes := Parse_Meminfo_Value (Val);
                     Found_Total := True;
                  elsif Key = "MemFree" then
                     Result.Free_Bytes := Parse_Meminfo_Value (Val);
                     Found_Free := True;
                  elsif Key = "MemAvailable" then
                     Result.Available_Bytes := Parse_Meminfo_Value (Val);
                     Found_Available := True;
                  elsif Key = "Buffers" then
                     Result.Buffers_Bytes := Parse_Meminfo_Value (Val);
                  elsif Key = "Cached" then
                     Result.Cached_Bytes := Parse_Meminfo_Value (Val);
                  end if;
               exception
                  when Constraint_Error =>
                     null;
               end;
            end if;
         end;
      end loop;

      Ada.Text_IO.Close (File);

      if not Found_Total then
         raise System_Info_Error with "Missing MemTotal in '" & Path & "'";
      end if;

      if not Found_Available and then Found_Free then
         Result.Available_Bytes := Result.Free_Bytes;
      end if;

      if Result.Total_Bytes > 0 then
         declare
            Pct : constant Interfaces.Unsigned_64 :=
              (Result.Available_Bytes * 100) / Result.Total_Bytes;
         begin
            Result.Available_Percent :=
              Natural (Interfaces.Unsigned_64'Min (Pct, 100));
         end;
      end if;

      return Result;
   exception
      when others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         raise;
   end Get_Mem_Info;

end Posix_Utils.System_Info;
