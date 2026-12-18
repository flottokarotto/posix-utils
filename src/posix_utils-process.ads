--  SPDX-License-Identifier: 0BSD

with Ada.Containers.Indefinite_Vectors;
with Ada.Strings.Unbounded;
with Interfaces;

--  Process, credentials, safe subprocess execution (without shell injection), and power control.
package Posix_Utils.Process is

   Process_Error   : exception;
   Privilege_Error : exception;

   type User_ID is new Interfaces.Unsigned_32;
   type Group_ID is new Interfaces.Unsigned_32;

   package String_Vectors is new Ada.Containers.Indefinite_Vectors
     (Index_Type   => Positive,
      Element_Type => String);

   subtype Argument_List is String_Vectors.Vector;
   Empty_Arguments : constant Argument_List := String_Vectors.Empty_Vector;

   type Command_Result is record
      Exit_Code   : Integer := -1;
      Term_Signal : Integer := 0;
      Stdout      : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Stderr      : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
   end record;

   function Succeeded (Result : Command_Result) return Boolean is
     (Result.Exit_Code = 0 and then Result.Term_Signal = 0);

   function Get_Uid return User_ID;
   function Get_Effective_Uid return User_ID;
   function Get_Gid return Group_ID;
   function Get_Effective_Gid return Group_ID;
   function Is_Root return Boolean;

   procedure Set_Uid (UID : User_ID);
   procedure Set_Gid (GID : Group_ID);

   --  Permanently relinquishes elevated privileges using the real UID/GID (CERT POS37-C).
   procedure Drop_Privileges_Permanent;

   --  Permanently relinquishes elevated privileges to the specified UID/GID (must be non-zero).
   procedure Drop_Privileges_Permanent (Target_UID : User_ID; Target_GID : Group_ID);

   procedure Daemonize
     (No_Change_Directory : Boolean := False;
      No_Close            : Boolean := False);

   --  Executes Command directly via fork/execvp without invoking a shell.
   function Spawn
     (Command      : String;
      Arguments    : Argument_List := Empty_Arguments;
      Merge_Stderr : Boolean := False) return Command_Result;

   --  Executes Command via Spawn and raises Process_Error if exit code /= 0 or signaled.
   --  Returns captured Stdout on success.
   function Run
     (Command   : String;
      Arguments : Argument_List := Empty_Arguments) return String;

   procedure Run
     (Command   : String;
      Arguments : Argument_List := Empty_Arguments);

   --  Explicit shell invocation (/bin/sh -c Command) when shell features are intentionally needed.
   function Run_Shell
     (Command      : String;
      Merge_Stderr : Boolean := False) return Command_Result;

   procedure Reboot (Use_Sudo : Boolean := not Is_Root);
   procedure Shutdown (Use_Sudo : Boolean := not Is_Root);

end Posix_Utils.Process;
