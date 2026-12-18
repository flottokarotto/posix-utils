--  SPDX-License-Identifier: 0BSD

with Interfaces.C;
with Interfaces.C.Strings;
with Posix_Utils.Errno;

package body Posix_Utils.Inotify is

   use type Interfaces.C.int;
   use type Interfaces.Unsigned_32;
   use type System.Address;

   Bit_Modify      : constant Interfaces.Unsigned_32 := 1;
   Bit_Create      : constant Interfaces.Unsigned_32 := 2;
   Bit_Delete      : constant Interfaces.Unsigned_32 := 4;
   Bit_Close_Write : constant Interfaces.Unsigned_32 := 8;
   Bit_Moved_From  : constant Interfaces.Unsigned_32 := 16;
   Bit_Moved_To    : constant Interfaces.Unsigned_32 := 32;
   Bit_Attrib      : constant Interfaces.Unsigned_32 := 64;
   Bit_Delete_Self : constant Interfaces.Unsigned_32 := 128;
   Bit_Move_Self   : constant Interfaces.Unsigned_32 := 256;

   function C_Inotify_Create return System.Address
     with Import, Convention => C, External_Name => "pu_inotify_create";

   function C_Inotify_Destroy (Inst : System.Address) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_inotify_destroy";

   function C_Inotify_Add_Watch
     (Inst          : System.Address;
      Path          : Interfaces.C.Strings.chars_ptr;
      Portable_Mask : Interfaces.Unsigned_32) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_inotify_add_watch";

   function C_Inotify_Rm_Watch
     (Inst : System.Address;
      WD   : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_inotify_rm_watch";

   function C_Inotify_Poll
     (Inst       : System.Address;
      Timeout_Ms : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_inotify_poll";

   function C_Inotify_Next_Event
     (Inst          : System.Address;
      WD            : out Interfaces.C.int;
      Portable_Mask : out Interfaces.Unsigned_32;
      Cookie        : out Interfaces.Unsigned_32;
      Is_Dir        : out Interfaces.C.int;
      Name_Buf      : System.Address;
      Name_Buf_Len  : Interfaces.C.size_t) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_inotify_next_event";

   function Encode_Mask (Mask : Event_Mask) return Interfaces.Unsigned_32 is
      Val : Interfaces.Unsigned_32 := 0;
   begin
      if Mask.Modify then      Val := Val or Bit_Modify;      end if;
      if Mask.Create then      Val := Val or Bit_Create;      end if;
      if Mask.Delete then      Val := Val or Bit_Delete;      end if;
      if Mask.Close_Write then Val := Val or Bit_Close_Write; end if;
      if Mask.Moved_From then  Val := Val or Bit_Moved_From;  end if;
      if Mask.Moved_To then    Val := Val or Bit_Moved_To;    end if;
      if Mask.Attrib then      Val := Val or Bit_Attrib;      end if;
      if Mask.Delete_Self then Val := Val or Bit_Delete_Self; end if;
      if Mask.Move_Self then   Val := Val or Bit_Move_Self;   end if;
      return Val;
   end Encode_Mask;

   function Decode_Mask (Raw : Interfaces.Unsigned_32) return Event_Mask is
   begin
      return
        (Modify      => (Raw and Bit_Modify) /= 0,
         Create      => (Raw and Bit_Create) /= 0,
         Delete      => (Raw and Bit_Delete) /= 0,
         Close_Write => (Raw and Bit_Close_Write) /= 0,
         Moved_From  => (Raw and Bit_Moved_From) /= 0,
         Moved_To    => (Raw and Bit_Moved_To) /= 0,
         Attrib      => (Raw and Bit_Attrib) /= 0,
         Delete_Self => (Raw and Bit_Delete_Self) /= 0,
         Move_Self   => (Raw and Bit_Move_Self) /= 0);
   end Decode_Mask;

   overriding procedure Finalize (Self : in out Watcher) is
   begin
      if Self.Handle /= System.Null_Address then
         declare
            Ignored : constant Interfaces.C.int := C_Inotify_Destroy (Self.Handle);
            pragma Unreferenced (Ignored);
         begin
            Self.Handle := System.Null_Address;
         end;
      end if;
   end Finalize;

   procedure Open (Self : in out Watcher) is
   begin
      if Self.Handle /= System.Null_Address then
         return;
      end if;
      Self.Handle := C_Inotify_Create;
      if Self.Handle = System.Null_Address then
         raise Inotify_Error with Errno.Format_Error ("inotify_init1() failed");
      end if;
   end Open;

   function Is_Open (Self : Watcher) return Boolean is
   begin
      return Self.Handle /= System.Null_Address;
   end Is_Open;

   procedure Close (Self : in out Watcher) is
      H : constant System.Address := Self.Handle;
   begin
      if H = System.Null_Address then
         return;
      end if;
      Self.Handle := System.Null_Address;
      if C_Inotify_Destroy (H) /= 0 then
         raise Inotify_Error with Errno.Format_Error ("inotify close() failed");
      end if;
   end Close;

   function Add_Watch
     (Self : in out Watcher;
      Path : String;
      Mask : Event_Mask := Default_Mask) return Watch_Descriptor
   is
      C_Path : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (Path);
      WD     : Interfaces.C.int;
   begin
      if Path'Length = 0 then
         Interfaces.C.Strings.Free (C_Path);
         raise Invalid_Argument with "Watch path cannot be empty";
      end if;

      if not Is_Open (Self) then
         Open (Self);
      end if;

      WD := C_Inotify_Add_Watch (Self.Handle, C_Path, Encode_Mask (Mask));
      Interfaces.C.Strings.Free (C_Path);

      if WD < 0 then
         raise Inotify_Error
           with Errno.Format_Error ("inotify_add_watch('" & Path & "') failed");
      end if;

      return Watch_Descriptor (WD);
   exception
      when others =>
         Interfaces.C.Strings.Free (C_Path);
         raise;
   end Add_Watch;

   procedure Remove_Watch
     (Self : in out Watcher;
      WD   : Watch_Descriptor)
   is
   begin
      if not Is_Open (Self) then
         raise Inotify_Error with "Inotify watcher is closed";
      end if;
      if C_Inotify_Rm_Watch (Self.Handle, Interfaces.C.int (WD)) /= 0 then
         raise Inotify_Error with Errno.Format_Error ("inotify_rm_watch() failed");
      end if;
   end Remove_Watch;

   function Wait_Events
     (Self    : in out Watcher;
      Timeout : Duration := -1.0) return Event_Vectors.Vector
   is
      Timeout_Ms : Interfaces.C.int;
      Poll_RC    : Interfaces.C.int;
      Result     : Event_Vectors.Vector;
   begin
      if not Is_Open (Self) then
         raise Inotify_Error with "Inotify watcher is closed";
      end if;

      if Timeout < 0.0 then
         Timeout_Ms := -1;
      else
         declare
            Max_Ms : constant Duration := Duration (Interfaces.C.int'Last) / 1000.0;
         begin
            if Timeout >= Max_Ms then
               Timeout_Ms := Interfaces.C.int'Last;
            else
               Timeout_Ms := Interfaces.C.int (Timeout * 1000.0);
            end if;
         end;
      end if;

      Poll_RC := C_Inotify_Poll (Self.Handle, Timeout_Ms);
      if Poll_RC < 0 then
         raise Inotify_Error with Errno.Format_Error ("inotify poll() failed");
      elsif Poll_RC = 0 then
         return Result;
      end if;

      loop
         declare
            WD       : Interfaces.C.int := 0;
            Mask_Raw : Interfaces.Unsigned_32 := 0;
            Cookie   : Interfaces.Unsigned_32 := 0;
            Is_Dir   : Interfaces.C.int := 0;
            Name_Buf : aliased Interfaces.C.char_array (1 .. 512) :=
              [others => Interfaces.C.nul];
            RC       : constant Interfaces.C.int :=
              C_Inotify_Next_Event
                (Inst          => Self.Handle,
                 WD            => WD,
                 Portable_Mask => Mask_Raw,
                 Cookie        => Cookie,
                 Is_Dir        => Is_Dir,
                 Name_Buf      => Name_Buf (Name_Buf'First)'Address,
                 Name_Buf_Len  => Name_Buf'Length);
         begin
            if RC < 0 then
               raise Inotify_Error with Errno.Format_Error ("inotify read() failed");
            elsif RC = 0 then
               exit;
            else
               Result.Append
                 (Event'
                    (Watch  => Watch_Descriptor (WD),
                     Mask   => Decode_Mask (Mask_Raw),
                     Cookie => Cookie,
                     Is_Dir => (Is_Dir /= 0),
                     Name   => Ada.Strings.Unbounded.To_Unbounded_String
                       (Interfaces.C.To_Ada (Name_Buf, Trim_Nul => True))));
            end if;
         end;
      end loop;

      return Result;
   end Wait_Events;

end Posix_Utils.Inotify;
