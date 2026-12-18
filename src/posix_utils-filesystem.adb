--  SPDX-License-Identifier: 0BSD

with Ada.Directories;
with Ada.IO_Exceptions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Interfaces.C;
with Interfaces.C.Strings;
with Posix_Utils.Errno;

package body Posix_Utils.Filesystem is

   use type Interfaces.C.int;
   use type Interfaces.Integer_32;

   type C_Statvfs_T is record
      Block_Size       : Interfaces.Unsigned_64;
      Total_Blocks     : Interfaces.Unsigned_64;
      Free_Blocks      : Interfaces.Unsigned_64;
      Available_Blocks : Interfaces.Unsigned_64;
      Total_Bytes      : Interfaces.Unsigned_64;
      Free_Bytes       : Interfaces.Unsigned_64;
      Available_Bytes  : Interfaces.Unsigned_64;
      Used_Bytes       : Interfaces.Unsigned_64;
      Usage_Percent    : Interfaces.Integer_32;
   end record
     with Convention => C;

   function C_Statvfs
     (Path : Interfaces.C.Strings.chars_ptr;
      Out_Vfs : out C_Statvfs_T) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_statvfs";

   function C_Lookup_Uid
     (User    : Interfaces.C.Strings.chars_ptr;
      UID_Out : out Interfaces.Unsigned_32) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_lookup_uid";

   function C_Lookup_Gid
     (Group   : Interfaces.C.Strings.chars_ptr;
      GID_Out : out Interfaces.Unsigned_32) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_lookup_gid";

   function C_Chown
     (Path : Interfaces.C.Strings.chars_ptr;
      UID  : Interfaces.Unsigned_32;
      GID  : Interfaces.Unsigned_32) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_chown";

   function Get_Disk_Space (Path : String) return Disk_Space_Info is
      C_Path : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (Path);
      Info   : C_Statvfs_T;
      RC     : Interfaces.C.int;
   begin
      if Path'Length = 0 then
         Interfaces.C.Strings.Free (C_Path);
         raise Invalid_Argument with "Path cannot be empty";
      end if;

      RC := C_Statvfs (C_Path, Info);
      Interfaces.C.Strings.Free (C_Path);

      if RC /= 0 then
         raise Filesystem_Error
           with Errno.Format_Error ("statvfs failed for '" & Path & "'");
      end if;

      return
        (Block_Size      => Info.Block_Size,
         Total_Bytes     => Info.Total_Bytes,
         Free_Bytes      => Info.Free_Bytes,
         Available_Bytes => Info.Available_Bytes,
         Used_Bytes      => Info.Used_Bytes,
         Usage_Percent   => Natural (Info.Usage_Percent));
   exception
      when others =>
         Interfaces.C.Strings.Free (C_Path);
         raise;
   end Get_Disk_Space;

   function Get_Disk_Space_Usage (Path : String) return Natural is
   begin
      return Get_Disk_Space (Path).Usage_Percent;
   end Get_Disk_Space_Usage;

   function Unescape_Mount_Field (Field : String) return String is
      Result : Ada.Strings.Unbounded.Unbounded_String;
      I      : Positive := Field'First;
   begin
      while I <= Field'Last loop
         if Field (I) = '\' and then I + 3 <= Field'Last then
            declare
               Code : constant String := Field (I + 1 .. I + 3);
            begin
               if Code = "040" then
                  Ada.Strings.Unbounded.Append (Result, ' ');
                  I := I + 4;
               elsif Code = "011" then
                  Ada.Strings.Unbounded.Append (Result, ASCII.HT);
                  I := I + 4;
               elsif Code = "012" then
                  Ada.Strings.Unbounded.Append (Result, ASCII.LF);
                  I := I + 4;
               elsif Code = "134" then
                  Ada.Strings.Unbounded.Append (Result, '\');
                  I := I + 4;
               else
                  Ada.Strings.Unbounded.Append (Result, Field (I));
                  I := I + 1;
               end if;
            end;
         else
            Ada.Strings.Unbounded.Append (Result, Field (I));
            I := I + 1;
         end if;
      end loop;
      return Ada.Strings.Unbounded.To_String (Result);
   end Unescape_Mount_Field;

   function Get_Mounts (Proc_Mounts_Path : String := "/proc/mounts") return Mount_Vectors.Vector is
      File   : Ada.Text_IO.File_Type;
      Result : Mount_Vectors.Vector;
   begin
      begin
         Ada.Text_IO.Open (File => File, Mode => Ada.Text_IO.In_File, Name => Proc_Mounts_Path);
      exception
         when Ada.IO_Exceptions.Name_Error =>
            raise Filesystem_Error with "Mount table not found: '" & Proc_Mounts_Path & "'";
      end;

      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
            S1   : constant Natural := Ada.Strings.Fixed.Index (Line, " ");
            S2   : Natural;
            S3   : Natural;
            S4   : Natural;
         begin
            if S1 > Line'First then
               S2 := Ada.Strings.Fixed.Index (Line, " ", From => S1 + 1);
               if S2 > S1 + 1 then
                  S3 := Ada.Strings.Fixed.Index (Line, " ", From => S2 + 1);
                  if S3 > S2 + 1 then
                     S4 := Ada.Strings.Fixed.Index (Line, " ", From => S3 + 1);
                     declare
                        Opts_End : constant Positive :=
                          (if S4 > S3 + 1 then S4 - 1 else Line'Last);
                        Entry_Rec : constant Mount_Entry :=
                          (Device      => Ada.Strings.Unbounded.To_Unbounded_String
                             (Unescape_Mount_Field (Line (Line'First .. S1 - 1))),
                           Mount_Point => Ada.Strings.Unbounded.To_Unbounded_String
                             (Unescape_Mount_Field (Line (S1 + 1 .. S2 - 1))),
                           FS_Type     => Ada.Strings.Unbounded.To_Unbounded_String
                             (Line (S2 + 1 .. S3 - 1)),
                           Options     => Ada.Strings.Unbounded.To_Unbounded_String
                             (Line (S3 + 1 .. Opts_End)));
                     begin
                        Result.Append (Entry_Rec);
                     end;
                  end if;
               end if;
            end if;
         end;
      end loop;

      Ada.Text_IO.Close (File);
      return Result;
   exception
      when others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         raise;
   end Get_Mounts;

   function Normalize_Path (P : String) return String is
   begin
      if P'Length > 1 and then P (P'Last) = '/' then
         return Normalize_Path (P (P'First .. P'Last - 1));
      end if;
      return P;
   end Normalize_Path;

   function Is_Mount_Point
     (Path             : String;
      Proc_Mounts_Path : String := "/proc/mounts") return Boolean
   is
   begin
      if Path'Length = 0 then
         return False;
      end if;

      declare
         Norm   : constant String := Normalize_Path (Path);
         Is_Dev : constant Boolean :=
           Norm'Length >= 5 and then Norm (Norm'First .. Norm'First + 4) = "/dev/";
         Mounts : constant Mount_Vectors.Vector := Get_Mounts (Proc_Mounts_Path);
      begin
         for M of Mounts loop
            if Is_Dev then
               if Ada.Strings.Unbounded.To_String (M.Device) = Norm then
                  return True;
               end if;
            else
               if Ada.Strings.Unbounded.To_String (M.Mount_Point) = Norm then
                  return True;
               end if;
            end if;
         end loop;
         return False;
      end;
   end Is_Mount_Point;

   procedure Chown_Single
     (Path : String;
      UID  : Process.User_ID;
      GID  : Process.Group_ID)
   is
      C_Path : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (Path);
      RC     : Interfaces.C.int;
   begin
      RC := C_Chown (C_Path, Interfaces.Unsigned_32 (UID), Interfaces.Unsigned_32 (GID));
      Interfaces.C.Strings.Free (C_Path);
      if RC /= 0 then
         raise Filesystem_Error
           with Errno.Format_Error ("chown failed for '" & Path & "'");
      end if;
   exception
      when others =>
         Interfaces.C.Strings.Free (C_Path);
         raise;
   end Chown_Single;

   procedure Chown_Recursive
     (Dir_Path : String;
      UID      : Process.User_ID;
      GID      : Process.Group_ID)
   is
      Search : Ada.Directories.Search_Type;
      Item   : Ada.Directories.Directory_Entry_Type;
      use all type Ada.Directories.File_Kind;
   begin
      Chown_Single (Dir_Path, UID, GID);
      Ada.Directories.Start_Search
        (Search    => Search,
         Directory => Dir_Path,
         Pattern   => "");
      while Ada.Directories.More_Entries (Search) loop
         Ada.Directories.Get_Next_Entry (Search, Item);
         declare
            Name : constant String := Ada.Directories.Simple_Name (Item);
            Full : constant String := Ada.Directories.Full_Name (Item);
         begin
            if Name /= "." and then Name /= ".." then
               if Ada.Directories.Kind (Item) = Directory then
                  Chown_Recursive (Full, UID, GID);
               else
                  Chown_Single (Full, UID, GID);
               end if;
            end if;
         end;
      end loop;
      Ada.Directories.End_Search (Search);
   exception
      when others =>
         Ada.Directories.End_Search (Search);
         raise;
   end Chown_Recursive;

   procedure Change_Ownership
     (Path      : String;
      User      : String;
      Group     : String;
      Recursive : Boolean := False)
   is
      C_User  : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (User);
      C_Group : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (Group);
      UID     : Interfaces.Unsigned_32 := 0;
      GID     : Interfaces.Unsigned_32 := 0;
      RC_U    : Interfaces.C.int;
      RC_G    : Interfaces.C.int;
   begin
      if Path'Length = 0 or else User'Length = 0 or else Group'Length = 0 then
         Interfaces.C.Strings.Free (C_User);
         Interfaces.C.Strings.Free (C_Group);
         raise Invalid_Argument with "Path, User, and Group must be non-empty";
      end if;

      RC_U := C_Lookup_Uid (C_User, UID);
      if RC_U /= 0 then
         declare
            Msg : constant String := Errno.Format_Error ("User lookup failed for '" & User & "'");
         begin
            Interfaces.C.Strings.Free (C_User);
            Interfaces.C.Strings.Free (C_Group);
            raise Filesystem_Error with Msg;
         end;
      end if;

      RC_G := C_Lookup_Gid (C_Group, GID);
      Interfaces.C.Strings.Free (C_User);
      Interfaces.C.Strings.Free (C_Group);

      if RC_G /= 0 then
         raise Filesystem_Error
           with Errno.Format_Error ("Group lookup failed for '" & Group & "'");
      end if;

      Change_Ownership
        (Path      => Path,
         UID       => Process.User_ID (UID),
         GID       => Process.Group_ID (GID),
         Recursive => Recursive);
   exception
      when others =>
         Interfaces.C.Strings.Free (C_User);
         Interfaces.C.Strings.Free (C_Group);
         raise;
   end Change_Ownership;

   procedure Change_Ownership
     (Path      : String;
      UID       : Process.User_ID;
      GID       : Process.Group_ID;
      Recursive : Boolean := False)
   is
      use all type Ada.Directories.File_Kind;
   begin
      if Path'Length = 0 then
         raise Invalid_Argument with "Path cannot be empty";
      end if;

      if Recursive and then Ada.Directories.Exists (Path)
        and then Ada.Directories.Kind (Path) = Directory
      then
         Chown_Recursive (Path, UID, GID);
      else
         Chown_Single (Path, UID, GID);
      end if;
   end Change_Ownership;

end Posix_Utils.Filesystem;
