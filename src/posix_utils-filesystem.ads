--  SPDX-License-Identifier: 0BSD

with Ada.Containers.Vectors;
with Ada.Strings.Unbounded;
with Interfaces;
with Posix_Utils.Process;

--  Filesystem utilities: disk space (statvfs), mount table queries, and ownership management.
package Posix_Utils.Filesystem is

   Filesystem_Error : exception;

   type Disk_Space_Info is record
      Block_Size       : Interfaces.Unsigned_64 := 0;
      Total_Bytes      : Interfaces.Unsigned_64 := 0;
      Free_Bytes       : Interfaces.Unsigned_64 := 0;
      Available_Bytes  : Interfaces.Unsigned_64 := 0;
      Used_Bytes       : Interfaces.Unsigned_64 := 0;
      Usage_Percent    : Natural range 0 .. 100 := 0;
   end record;

   function Get_Disk_Space (Path : String) return Disk_Space_Info;
   function Get_Disk_Space_Usage (Path : String) return Natural;

   type Mount_Entry is record
      Device      : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Mount_Point : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      FS_Type     : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Options     : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
   end record;

   package Mount_Vectors is new Ada.Containers.Vectors
     (Index_Type   => Positive,
      Element_Type => Mount_Entry);

   function Get_Mounts (Proc_Mounts_Path : String := "/proc/mounts") return Mount_Vectors.Vector;

   --  Returns True if Path matches either a mounted device (/dev/...) or a mount point directory.
   function Is_Mount_Point
     (Path             : String;
      Proc_Mounts_Path : String := "/proc/mounts") return Boolean;

   procedure Change_Ownership
     (Path      : String;
      User      : String;
      Group     : String;
      Recursive : Boolean := False);

   procedure Change_Ownership
     (Path      : String;
      UID       : Process.User_ID;
      GID       : Process.Group_ID;
      Recursive : Boolean := False);

end Posix_Utils.Filesystem;
