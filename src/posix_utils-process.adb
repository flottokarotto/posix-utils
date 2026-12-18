--  SPDX-License-Identifier: 0BSD

with Interfaces.C;
with Interfaces.C.Strings;
with Posix_Utils.Errno;
with System;

package body Posix_Utils.Process is

   use type Interfaces.C.int;
   use type Interfaces.C.size_t;
   use type Interfaces.C.Strings.chars_ptr;
   use type Interfaces.Integer_32;

   type C_Spawn_Result is record
      Exit_Code   : Interfaces.Integer_32;
      Term_Signal : Interfaces.Integer_32;
      Stdout_Buf  : System.Address;
      Stdout_Len  : Interfaces.C.size_t;
      Stderr_Buf  : System.Address;
      Stderr_Len  : Interfaces.C.size_t;
   end record
     with Convention => C;

   type Chars_Ptr_Array is array (Interfaces.C.size_t range <>) of aliased Interfaces.C.Strings.chars_ptr
     with Convention => C;

   function C_Getuid return Interfaces.Unsigned_32
     with Import, Convention => C, External_Name => "pu_getuid";

   function C_Geteuid return Interfaces.Unsigned_32
     with Import, Convention => C, External_Name => "pu_geteuid";

   function C_Getgid return Interfaces.Unsigned_32
     with Import, Convention => C, External_Name => "pu_getgid";

   function C_Getegid return Interfaces.Unsigned_32
     with Import, Convention => C, External_Name => "pu_getegid";

   function C_Setuid (UID : Interfaces.Unsigned_32) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_setuid";

   function C_Setgid (GID : Interfaces.Unsigned_32) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_setgid";

   function C_Drop_Privileges_Permanent
     (Target_UID   : Interfaces.Unsigned_32;
      Target_GID   : Interfaces.Unsigned_32;
      Use_Real_IDs : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_drop_privileges_permanent";

   function C_Daemon (Nochdir : Interfaces.C.int; Noclose : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_daemon";

   function C_Spawn
     (Argv         : System.Address;
      Merge_Stderr : Interfaces.C.int;
      Out_Result   : out C_Spawn_Result) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_spawn";

   procedure C_Spawn_Result_Free (Res : in out C_Spawn_Result)
     with Import, Convention => C, External_Name => "pu_spawn_result_free";

   function Copy_Buffer
     (Ptr : System.Address;
      Len : Interfaces.C.size_t) return Ada.Strings.Unbounded.Unbounded_String
   is
      use type System.Address;
   begin
      if Ptr = System.Null_Address or else Len = 0 then
         return Ada.Strings.Unbounded.Null_Unbounded_String;
      end if;

      declare
         Raw : Interfaces.C.char_array (1 .. Len)
           with Import, Address => Ptr;
      begin
         return Ada.Strings.Unbounded.To_Unbounded_String
           (Interfaces.C.To_Ada (Raw, Trim_Nul => False));
      end;
   end Copy_Buffer;

   function Get_Uid return User_ID is
   begin
      return User_ID (C_Getuid);
   end Get_Uid;

   function Get_Effective_Uid return User_ID is
   begin
      return User_ID (C_Geteuid);
   end Get_Effective_Uid;

   function Get_Gid return Group_ID is
   begin
      return Group_ID (C_Getgid);
   end Get_Gid;

   function Get_Effective_Gid return Group_ID is
   begin
      return Group_ID (C_Getegid);
   end Get_Effective_Gid;

   function Is_Root return Boolean is
   begin
      return Get_Effective_Uid = 0;
   end Is_Root;

   procedure Set_Uid (UID : User_ID) is
   begin
      if C_Setuid (Interfaces.Unsigned_32 (UID)) /= 0 then
         raise Privilege_Error with Errno.Format_Error ("setuid failed");
      end if;
   end Set_Uid;

   procedure Set_Gid (GID : Group_ID) is
   begin
      if C_Setgid (Interfaces.Unsigned_32 (GID)) /= 0 then
         raise Privilege_Error with Errno.Format_Error ("setgid failed");
      end if;
   end Set_Gid;

   procedure Drop_Privileges_Permanent is
   begin
      if C_Drop_Privileges_Permanent (0, 0, 1) /= 0 then
         raise Privilege_Error
           with Errno.Format_Error ("Failed to permanently drop privileges");
      end if;
   end Drop_Privileges_Permanent;

   procedure Drop_Privileges_Permanent (Target_UID : User_ID; Target_GID : Group_ID) is
   begin
      if C_Drop_Privileges_Permanent
           (Interfaces.Unsigned_32 (Target_UID),
            Interfaces.Unsigned_32 (Target_GID),
            0) /= 0
      then
         raise Privilege_Error
           with Errno.Format_Error ("Failed to permanently drop privileges");
      end if;
   end Drop_Privileges_Permanent;

   procedure Daemonize
     (No_Change_Directory : Boolean := False;
      No_Close            : Boolean := False)
   is
      Nochdir_Flag : constant Interfaces.C.int := (if No_Change_Directory then 1 else 0);
      Noclose_Flag : constant Interfaces.C.int := (if No_Close then 1 else 0);
   begin
      if C_Daemon (Nochdir_Flag, Noclose_Flag) /= 0 then
         raise Process_Error with Errno.Format_Error ("daemon() failed");
      end if;
   end Daemonize;

   function Spawn
     (Command      : String;
      Arguments    : Argument_List := Empty_Arguments;
      Merge_Stderr : Boolean := False) return Command_Result
   is
      Arg_Count : constant Interfaces.C.size_t :=
        Interfaces.C.size_t (Arguments.Length);
      Argv : Chars_Ptr_Array (0 .. Arg_Count + 1) :=
        [others => Interfaces.C.Strings.Null_Ptr];
      C_Res : C_Spawn_Result :=
        (Exit_Code   => -1,
         Term_Signal => 0,
         Stdout_Buf  => System.Null_Address,
         Stdout_Len  => 0,
         Stderr_Buf  => System.Null_Address,
         Stderr_Len  => 0);

      procedure Cleanup is
      begin
         for I in Argv'Range loop
            if Argv (I) /= Interfaces.C.Strings.Null_Ptr then
               Interfaces.C.Strings.Free (Argv (I));
            end if;
         end loop;
         C_Spawn_Result_Free (C_Res);
      end Cleanup;

      Idx : Interfaces.C.size_t := 1;
      RC  : Interfaces.C.int;
   begin
      if Command'Length = 0 then
         raise Invalid_Argument with "Command cannot be empty";
      end if;

      Argv (0) := Interfaces.C.Strings.New_String (Command);
      for Arg of Arguments loop
         Argv (Idx) := Interfaces.C.Strings.New_String (Arg);
         Idx := Idx + 1;
      end loop;
      Argv (Arg_Count + 1) := Interfaces.C.Strings.Null_Ptr;

      RC := C_Spawn
        (Argv         => Argv (0)'Address,
         Merge_Stderr => (if Merge_Stderr then 1 else 0),
         Out_Result   => C_Res);

      if RC /= 0 then
         declare
            Msg : constant String :=
              Errno.Format_Error ("Failed to spawn '" & Command & "'");
         begin
            Cleanup;
            raise Process_Error with Msg;
         end;
      end if;

      declare
         Result : constant Command_Result :=
           (Exit_Code   => Integer (C_Res.Exit_Code),
            Term_Signal => Integer (C_Res.Term_Signal),
            Stdout      => Copy_Buffer (C_Res.Stdout_Buf, C_Res.Stdout_Len),
            Stderr      => Copy_Buffer (C_Res.Stderr_Buf, C_Res.Stderr_Len));
      begin
         Cleanup;
         return Result;
      end;
   exception
      when others =>
         Cleanup;
         raise;
   end Spawn;

   function Run
     (Command   : String;
      Arguments : Argument_List := Empty_Arguments) return String
   is
      Res : constant Command_Result := Spawn (Command, Arguments, Merge_Stderr => False);
   begin
      if not Succeeded (Res) then
         declare
            Err_Text : constant String := Ada.Strings.Unbounded.To_String (Res.Stderr);
            Out_Text : constant String := Ada.Strings.Unbounded.To_String (Res.Stdout);
            Detail   : constant String :=
              (if Err_Text'Length > 0 then Err_Text else Out_Text);
         begin
            if Res.Term_Signal /= 0 then
               raise Process_Error
                 with "Command '" & Command & "' terminated by signal" &
                 Integer'Image (Res.Term_Signal) &
                 (if Detail'Length > 0 then ": " & Detail else "");
            else
               raise Process_Error
                 with "Command '" & Command & "' failed with exit code" &
                 Integer'Image (Res.Exit_Code) &
                 (if Detail'Length > 0 then ": " & Detail else "");
            end if;
         end;
      end if;
      return Ada.Strings.Unbounded.To_String (Res.Stdout);
   end Run;

   procedure Run
     (Command   : String;
      Arguments : Argument_List := Empty_Arguments)
   is
      Ignored : constant String := Run (Command, Arguments);
      pragma Unreferenced (Ignored);
   begin
      null;
   end Run;

   function Run_Shell
     (Command      : String;
      Merge_Stderr : Boolean := False) return Command_Result
   is
      Args : Argument_List;
   begin
      Args.Append ("-c");
      Args.Append (Command);
      return Spawn ("/bin/sh", Args, Merge_Stderr => Merge_Stderr);
   end Run_Shell;

   procedure Reboot (Use_Sudo : Boolean := not Is_Root) is
      Args : Argument_List;
   begin
      if Use_Sudo then
         Args.Append ("reboot");
         Run ("sudo", Args);
      else
         Run ("reboot", Empty_Arguments);
      end if;
   end Reboot;

   procedure Shutdown (Use_Sudo : Boolean := not Is_Root) is
      Args : Argument_List;
   begin
      if Use_Sudo then
         Args.Append ("shutdown");
         Args.Append ("-h");
         Args.Append ("now");
         Run ("sudo", Args);
      else
         Args.Append ("-h");
         Args.Append ("now");
         Run ("shutdown", Args);
      end if;
   end Shutdown;

end Posix_Utils.Process;
