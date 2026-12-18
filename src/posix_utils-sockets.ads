with Ada.Finalization;
with Ada.Streams;
with GNAT.C_Time;
with GNAT.Sockets;
with Interfaces;
with Interfaces.C;
with Posix_Utils.Network;

--  RAII POSIX socket wrapper supporting AF_UNIX, AF_INET, AF_INET6, AF_PACKET,
--  kernel SO_TIMESTAMPNS packet timestamps, GNAT.Sockets interoperability, and generic Typed_IO.
package Posix_Utils.Sockets is

   Socket_Error  : exception;
   Timeout_Error : exception;

   type Domain_Type is (AF_UNIX, AF_INET, AF_INET6, AF_PACKET);
   type Socket_Kind is (SOCK_STREAM, SOCK_DGRAM, SOCK_RAW);
   type Shutdown_Mode is (Receive_Only, Send_Only, Both);

   type Socket_Type is new Ada.Finalization.Limited_Controlled with private;

   procedure Open
     (Self     : in out Socket_Type;
      Domain   : Domain_Type;
      Kind     : Socket_Kind;
      Protocol : Interfaces.Unsigned_16 := 0);

   procedure Open_Unix_Stream (Self : in out Socket_Type);
   procedure Open_Unix_Datagram (Self : in out Socket_Type);
   procedure Open_Packet_Raw
     (Self       : in out Socket_Type;
      Ether_Type : Interfaces.Unsigned_16);

   function Is_Open (Self : Socket_Type) return Boolean;
   function Raw_FD (Self : Socket_Type) return Integer;

   procedure Close (Self : in out Socket_Type);

   --  Borrows the underlying file descriptor for use with GNAT.Sockets.
   --  Ownership remains with Self (Self will still close the FD on Finalize/Close).
   function As_GNAT (Self : Socket_Type) return GNAT.Sockets.Socket_Type;

   --  Transfers ownership of the underlying file descriptor to GNAT.Sockets.
   --  After this call, Self is closed/empty and will not close the FD on Finalize.
   function Release_To_GNAT (Self : in out Socket_Type) return GNAT.Sockets.Socket_Type;

   procedure Bind_Unix (Self : Socket_Type; Path : String);
   procedure Connect_Unix (Self : Socket_Type; Path : String);
   procedure Listen (Self : Socket_Type; Backlog : Positive := 16);
   procedure Accept_Connection (Self : Socket_Type; Client : in out Socket_Type);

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

private

   type Socket_Type is new Ada.Finalization.Limited_Controlled with record
      FD : Interfaces.C.int := Interfaces.C."-" (1);
   end record;

   overriding procedure Finalize (Self : in out Socket_Type);

end Posix_Utils.Sockets;
