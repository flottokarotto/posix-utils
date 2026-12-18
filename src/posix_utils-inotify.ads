--  SPDX-License-Identifier: 0BSD

with Ada.Containers.Vectors;
with Ada.Finalization;
with Ada.Strings.Unbounded;
with Interfaces;
with System;

--  Thread-safe, RAII-managed Linux inotify directory/file watcher.
package Posix_Utils.Inotify is

   Inotify_Error : exception;

   type Watch_Descriptor is new Integer;

   type Event_Mask is record
      Modify      : Boolean := False;
      Create      : Boolean := False;
      Delete      : Boolean := False;
      Close_Write : Boolean := False;
      Moved_From  : Boolean := False;
      Moved_To    : Boolean := False;
      Attrib      : Boolean := False;
      Delete_Self : Boolean := False;
      Move_Self   : Boolean := False;
   end record;

   Default_Mask : constant Event_Mask :=
     (Modify => True,
      Create => True,
      Delete => True,
      others => False);

   type Event is record
      Watch  : Watch_Descriptor := 0;
      Mask   : Event_Mask;
      Cookie : Interfaces.Unsigned_32 := 0;
      Is_Dir : Boolean := False;
      Name   : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
   end record;

   package Event_Vectors is new Ada.Containers.Vectors
     (Index_Type   => Positive,
      Element_Type => Event);

   type Watcher is new Ada.Finalization.Limited_Controlled with private;

   procedure Open (Self : in out Watcher);
   function Is_Open (Self : Watcher) return Boolean;
   procedure Close (Self : in out Watcher);

   function Add_Watch
     (Self : in out Watcher;
      Path : String;
      Mask : Event_Mask := Default_Mask) return Watch_Descriptor;

   procedure Remove_Watch
     (Self : in out Watcher;
      WD   : Watch_Descriptor);

   --  Waits up to Timeout seconds (negative means block indefinitely; 0.0 means non-blocking).
   --  Returns all available events, or an empty vector on timeout.
   function Wait_Events
     (Self    : in out Watcher;
      Timeout : Duration := -1.0) return Event_Vectors.Vector;

private

   type Watcher is new Ada.Finalization.Limited_Controlled with record
      Handle : System.Address := System.Null_Address;
   end record;

   overriding procedure Finalize (Self : in out Watcher);

end Posix_Utils.Inotify;
