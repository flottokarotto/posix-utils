--  SPDX-License-Identifier: 0BSD

with Ada.Finalization;
with Ada.Streams;
with GNAT.C_Time;
with GNAT.Sockets;
with Interfaces;
with Interfaces.C;
with Posix_Utils.Network;

--  POSIX socket handle supporting AF_UNIX, AF_INET, AF_INET6, AF_PACKET,
--  kernel SO_TIMESTAMPNS packet timestamps, GNAT.Sockets interoperability,
--  generic Typed_IO, and an optional RAII Scoped_Socket guard.
package Posix_Utils.Sockets is

   Socket_Error  : exception;
   Timeout_Error : exception;

   type Domain_Type is (AF_UNIX, AF_INET, AF_INET6, AF_PACKET);
   type Socket_Kind is (SOCK_STREAM, SOCK_DGRAM, SOCK_RAW);
   type Shutdown_Mode is (Receive_Only, Send_Only, Both);

   type Socket_Type is tagged private;
   No_Socket : constant Socket_Type;

   procedure Open
     (Self     : out Socket_Type;
      Domain   : Domain_Type;
      Kind     : Socket_Kind;
      Protocol : Interfaces.Unsigned_16 := 0);

   procedure Open_Unix_Stream (Self : out Socket_Type);
   procedure Open_Unix_Datagram (Self : out Socket_Type);
   procedure Open_Packet_Raw
     (Self       : out Socket_Type;
      Ether_Type : Interfaces.Unsigned_16);

   function Is_Open (Self : Socket_Type) return Boolean;
   function Raw_FD (Self : Socket_Type) return Integer;

   procedure Close (Self : in out Socket_Type);

   --  Explicit file-descriptor and GNAT.Sockets interoperability helpers.
   --  No ownership transfer / auto-close is performed unless Release_* is called
   --  to reset Self back to No_Socket.
   function From_FD (FD : Integer) return Socket_Type;
   function From_GNAT (Socket : GNAT.Sockets.Socket_Type) return Socket_Type;
   function Release_FD (Self : in out Socket_Type) return Integer;
   function As_GNAT (Self : Socket_Type) return GNAT.Sockets.Socket_Type;
   function Release_To_GNAT (Self : in out Socket_Type) return GNAT.Sockets.Socket_Type;

   procedure Bind_Unix (Self : Socket_Type; Path : String);
   procedure Connect_Unix (Self : Socket_Type; Path : String);
   procedure Listen (Self : Socket_Type; Backlog : Positive := 16);
   procedure Accept_Connection (Self : Socket_Type; Client : out Socket_Type);

   procedure Bind_Packet
     (Self       : Socket_Type;
      If_Index   : Network.Net_Device_Index;
      Ether_Type : Interfaces.Unsigned_16);

   procedure Shutdown (Self : Socket_Type; Mode : Shutdown_Mode := Both);

   procedure Set_Receive_Timeout (Self : Socket_Type; Timeout : Duration);
   procedure Set_Receive_Timeout (Self : Socket_Type; Timeout : GNAT.C_Time.timeval);
   procedure Set_Send_Timeout (Self : Socket_Type; Timeout : Duration);
   procedure Set_Send_Timeout (Self : Socket_Type; Timeout : GNAT.C_Time.timeval);

   procedure Set_Timestamp_Ns (Self : Socket_Type; Enabled : Boolean := True);

   procedure Send
     (Self : Socket_Type;
      Data : Ada.Streams.Stream_Element_Array;
      Last : out Ada.Streams.Stream_Element_Offset);

   procedure Send_All
     (Self : Socket_Type;
      Data : Ada.Streams.Stream_Element_Array);

   procedure Receive
     (Self   : Socket_Type;
      Buffer : out Ada.Streams.Stream_Element_Array;
      Last   : out Ada.Streams.Stream_Element_Offset);

   procedure Receive_With_Timestamp
     (Self          : Socket_Type;
      Buffer        : out Ada.Streams.Stream_Element_Array;
      Last          : out Ada.Streams.Stream_Element_Offset;
      Timestamp     : out GNAT.C_Time.timespec;
      Has_Timestamp : out Boolean);

   generic
      type Message_Type is private;
   package Typed_IO is
      procedure Send (Socket : Socket_Type; Message : Message_Type);
      function Receive (Socket : Socket_Type) return Message_Type;
      function Receive
        (Socket        : Socket_Type;
         Timestamp     : out GNAT.C_Time.timespec;
         Has_Timestamp : out Boolean) return Message_Type;
   end Typed_IO;

   --  Optional RAII scope guard that closes the adopted Socket_Type on scope exit,
   --  unless Release is called to transfer ownership out of the scope.
   package Scoped is
      type Guard_Type is new Ada.Finalization.Limited_Controlled with private;

      function Make (Socket : Socket_Type) return Guard_Type;
      procedure Adopt (Self : in out Guard_Type; Socket : Socket_Type);
      function Get (Self : Guard_Type) return Socket_Type;
      function Is_Open (Self : Guard_Type) return Boolean;
      procedure Close (Self : in out Guard_Type);
      function Release (Self : in out Guard_Type) return Socket_Type;

   private

      type Guard_Type is new Ada.Finalization.Limited_Controlled with record
         Sock : Socket_Type;
      end record;

      overriding procedure Finalize (Self : in out Guard_Type);

   end Scoped;

   subtype Scoped_Socket is Scoped.Guard_Type;
   function Make_Scoped (Socket : Socket_Type) return Scoped_Socket renames Scoped.Make;

private

   type Socket_Type is tagged record
      FD : Interfaces.C.int := Interfaces.C."-" (1);
   end record;

   No_Socket : constant Socket_Type := (FD => Interfaces.C."-" (1));

end Posix_Utils.Sockets;
