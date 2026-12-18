--  SPDX-License-Identifier: 0BSD

with Interfaces.C.Strings;
with Posix_Utils.Errno;
with System;

package body Posix_Utils.Sockets is

   use type Ada.Streams.Stream_Element_Offset;
   use type Interfaces.C.int;
   use type Interfaces.Integer_64;

   function C_Socket_Open
     (Domain_Idx : Interfaces.C.int;
      Kind_Idx   : Interfaces.C.int;
      Protocol   : Interfaces.Unsigned_16) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_open";

   function C_Socket_Close (FD : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_close";

   function C_Socket_Bind_Unix
     (FD   : Interfaces.C.int;
      Path : Interfaces.C.Strings.chars_ptr) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_bind_unix";

   function C_Socket_Connect_Unix
     (FD   : Interfaces.C.int;
      Path : Interfaces.C.Strings.chars_ptr) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_connect_unix";

   function C_Socket_Bind_Packet
     (FD         : Interfaces.C.int;
      Ifindex    : Interfaces.C.int;
      Ether_Type : Interfaces.Unsigned_16) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_bind_packet";

   function C_Socket_Listen
     (FD      : Interfaces.C.int;
      Backlog : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_listen";

   function C_Socket_Accept (FD : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_accept";

   function C_Socket_Shutdown
     (FD       : Interfaces.C.int;
      Mode_Idx : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_shutdown";

   function C_Socket_Set_Timeout
     (FD      : Interfaces.C.int;
      Is_Send : Interfaces.C.int;
      Sec     : Interfaces.Integer_64;
      Usec    : Interfaces.Integer_64) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_set_timeout";

   function C_Socket_Set_Timestamp_Ns
     (FD      : Interfaces.C.int;
      Enabled : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_socket_set_timestamp_ns";

   function C_Socket_Send
     (FD    : Interfaces.C.int;
      Buf   : System.Address;
      Len   : Interfaces.C.size_t;
      Flags : Interfaces.C.int) return Interfaces.Integer_64
     with Import, Convention => C, External_Name => "pu_socket_send";

   function C_Socket_Recv
     (FD    : Interfaces.C.int;
      Buf   : System.Address;
      Len   : Interfaces.C.size_t;
      Flags : Interfaces.C.int) return Interfaces.Integer_64
     with Import, Convention => C, External_Name => "pu_socket_recv";

   function C_Socket_Recvmsg_Timestamp
     (FD            : Interfaces.C.int;
      Buf           : System.Address;
      Len           : Interfaces.C.size_t;
      TV_Sec        : out Interfaces.Integer_64;
      TV_Nsec       : out Interfaces.Integer_64;
      Has_Timestamp : out Interfaces.C.int) return Interfaces.Integer_64
     with Import, Convention => C, External_Name => "pu_socket_recvmsg_timestamp";

   procedure Require_Open (Self : Socket_Type) is
   begin
      if Self.FD < 0 then
         raise Socket_Error with "Socket is closed";
      end if;
   end Require_Open;

   procedure Raise_IO_Error (Context : String) is
      Code : constant Errno.Error_Number := Errno.Last_Error;
   begin
      if Errno.Is_Would_Block (Code) then
         raise Timeout_Error with Errno.Format_Error (Context, Code);
      else
         raise Socket_Error with Errno.Format_Error (Context, Code);
      end if;
   end Raise_IO_Error;

   procedure Open
     (Self     : out Socket_Type;
      Domain   : Domain_Type;
      Kind     : Socket_Kind;
      Protocol : Interfaces.Unsigned_16 := 0)
   is
      New_FD : Interfaces.C.int;
   begin
      Self := No_Socket;

      New_FD := C_Socket_Open
        (Domain_Idx => Domain_Type'Pos (Domain),
         Kind_Idx   => Socket_Kind'Pos (Kind),
         Protocol   => Protocol);

      if New_FD < 0 then
         raise Socket_Error with Errno.Format_Error ("socket() failed");
      end if;

      Self.FD := New_FD;
   end Open;

   procedure Open_Unix_Stream (Self : out Socket_Type) is
   begin
      Open (Self, AF_UNIX, SOCK_STREAM);
   end Open_Unix_Stream;

   procedure Open_Unix_Datagram (Self : out Socket_Type) is
   begin
      Open (Self, AF_UNIX, SOCK_DGRAM);
   end Open_Unix_Datagram;

   procedure Open_Packet_Raw
     (Self       : out Socket_Type;
      Ether_Type : Interfaces.Unsigned_16)
   is
   begin
      Open (Self, AF_PACKET, SOCK_RAW, Ether_Type);
   end Open_Packet_Raw;

   function Is_Open (Self : Socket_Type) return Boolean is
   begin
      return Self.FD >= 0;
   end Is_Open;

   function Raw_FD (Self : Socket_Type) return Integer is
   begin
      Require_Open (Self);
      return Integer (Self.FD);
   end Raw_FD;

   procedure Close (Self : in out Socket_Type) is
      FD : constant Interfaces.C.int := Self.FD;
   begin
      if FD < 0 then
         return;
      end if;
      Self.FD := -1;
      if C_Socket_Close (FD) /= 0 then
         raise Socket_Error with Errno.Format_Error ("close() failed");
      end if;
   end Close;

   function From_FD (FD : Integer) return Socket_Type is
   begin
      if FD < 0 then
         raise Invalid_Argument with "File descriptor must be non-negative";
      end if;
      return (FD => Interfaces.C.int (FD));
   end From_FD;

   function From_GNAT (Socket : GNAT.Sockets.Socket_Type) return Socket_Type is
   begin
      return From_FD (GNAT.Sockets.To_C (Socket));
   end From_GNAT;

   function Release_FD (Self : in out Socket_Type) return Integer is
      FD : Integer;
   begin
      Require_Open (Self);
      FD := Integer (Self.FD);
      Self.FD := -1;
      return FD;
   end Release_FD;

   function As_GNAT (Self : Socket_Type) return GNAT.Sockets.Socket_Type is
   begin
      Require_Open (Self);
      return GNAT.Sockets.To_Ada (Integer (Self.FD));
   end As_GNAT;

   function Release_To_GNAT (Self : in out Socket_Type) return GNAT.Sockets.Socket_Type is
      FD : Interfaces.C.int;
   begin
      Require_Open (Self);
      FD := Self.FD;
      Self.FD := -1;
      return GNAT.Sockets.To_Ada (Integer (FD));
   end Release_To_GNAT;

   procedure Bind_Unix (Self : Socket_Type; Path : String) is
      C_Path : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (Path);
      RC     : Interfaces.C.int;
   begin
      Require_Open (Self);
      RC := C_Socket_Bind_Unix (Self.FD, C_Path);
      Interfaces.C.Strings.Free (C_Path);
      if RC /= 0 then
         raise Socket_Error with Errno.Format_Error ("bind(AF_UNIX, '" & Path & "') failed");
      end if;
   exception
      when others =>
         Interfaces.C.Strings.Free (C_Path);
         raise;
   end Bind_Unix;

   procedure Connect_Unix (Self : Socket_Type; Path : String) is
      C_Path : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (Path);
      RC     : Interfaces.C.int;
   begin
      Require_Open (Self);
      RC := C_Socket_Connect_Unix (Self.FD, C_Path);
      Interfaces.C.Strings.Free (C_Path);
      if RC /= 0 then
         raise Socket_Error with Errno.Format_Error ("connect(AF_UNIX, '" & Path & "') failed");
      end if;
   exception
      when others =>
         Interfaces.C.Strings.Free (C_Path);
         raise;
   end Connect_Unix;

   procedure Listen (Self : Socket_Type; Backlog : Positive := 16) is
   begin
      Require_Open (Self);
      if C_Socket_Listen (Self.FD, Interfaces.C.int (Backlog)) /= 0 then
         raise Socket_Error with Errno.Format_Error ("listen() failed");
      end if;
   end Listen;

   procedure Accept_Connection (Self : Socket_Type; Client : out Socket_Type) is
      New_FD : Interfaces.C.int;
   begin
      Client := No_Socket;
      Require_Open (Self);
      New_FD := C_Socket_Accept (Self.FD);
      if New_FD < 0 then
         Raise_IO_Error ("accept4() failed");
      end if;
      Client.FD := New_FD;
   end Accept_Connection;

   procedure Bind_Packet
     (Self       : Socket_Type;
      If_Index   : Network.Net_Device_Index;
      Ether_Type : Interfaces.Unsigned_16)
   is
   begin
      Require_Open (Self);
      if C_Socket_Bind_Packet (Self.FD, Interfaces.C.int (If_Index), Ether_Type) /= 0 then
         raise Socket_Error with Errno.Format_Error ("bind(AF_PACKET) failed");
      end if;
   end Bind_Packet;

   procedure Shutdown (Self : Socket_Type; Mode : Shutdown_Mode := Both) is
   begin
      Require_Open (Self);
      if C_Socket_Shutdown (Self.FD, Shutdown_Mode'Pos (Mode)) /= 0 then
         raise Socket_Error with Errno.Format_Error ("shutdown() failed");
      end if;
   end Shutdown;

   procedure Set_Receive_Timeout (Self : Socket_Type; Timeout : Duration) is
   begin
      Set_Receive_Timeout (Self, GNAT.C_Time.To_Timeval (Timeout));
   end Set_Receive_Timeout;

   procedure Set_Receive_Timeout (Self : Socket_Type; Timeout : GNAT.C_Time.timeval) is
   begin
      Require_Open (Self);
      if C_Socket_Set_Timeout
           (Self.FD,
            0,
            Interfaces.Integer_64 (Timeout.tv_sec),
            Interfaces.Integer_64 (Timeout.tv_usec)) /= 0
      then
         raise Socket_Error with Errno.Format_Error ("setsockopt(SO_RCVTIMEO) failed");
      end if;
   end Set_Receive_Timeout;

   procedure Set_Send_Timeout (Self : Socket_Type; Timeout : Duration) is
   begin
      Set_Send_Timeout (Self, GNAT.C_Time.To_Timeval (Timeout));
   end Set_Send_Timeout;

   procedure Set_Send_Timeout (Self : Socket_Type; Timeout : GNAT.C_Time.timeval) is
   begin
      Require_Open (Self);
      if C_Socket_Set_Timeout
           (Self.FD,
            1,
            Interfaces.Integer_64 (Timeout.tv_sec),
            Interfaces.Integer_64 (Timeout.tv_usec)) /= 0
      then
         raise Socket_Error with Errno.Format_Error ("setsockopt(SO_SNDTIMEO) failed");
      end if;
   end Set_Send_Timeout;

   procedure Set_Timestamp_Ns (Self : Socket_Type; Enabled : Boolean := True) is
   begin
      Require_Open (Self);
      if C_Socket_Set_Timestamp_Ns (Self.FD, (if Enabled then 1 else 0)) /= 0 then
         raise Socket_Error with Errno.Format_Error ("setsockopt(SO_TIMESTAMPNS) failed");
      end if;
   end Set_Timestamp_Ns;

   procedure Send
     (Self : Socket_Type;
      Data : Ada.Streams.Stream_Element_Array;
      Last : out Ada.Streams.Stream_Element_Offset)
   is
      Sent : Interfaces.Integer_64;
   begin
      Require_Open (Self);
      if Data'Length = 0 then
         Last := Data'First - 1;
         return;
      end if;

      Sent := C_Socket_Send
        (FD    => Self.FD,
         Buf   => Data (Data'First)'Address,
         Len   => Interfaces.C.size_t (Data'Length),
         Flags => 0);

      if Sent < 0 then
         Raise_IO_Error ("send() failed");
      end if;

      Last := Data'First + Ada.Streams.Stream_Element_Offset (Sent) - 1;
   end Send;

   procedure Send_All
     (Self : Socket_Type;
      Data : Ada.Streams.Stream_Element_Array)
   is
      Offset : Ada.Streams.Stream_Element_Offset := Data'First;
      Last   : Ada.Streams.Stream_Element_Offset;
   begin
      Require_Open (Self);
      while Offset <= Data'Last loop
         Send (Self, Data (Offset .. Data'Last), Last);
         if Last < Offset then
            raise Socket_Error with "send() wrote 0 bytes";
         end if;
         Offset := Last + 1;
      end loop;
   end Send_All;

   procedure Receive
     (Self   : Socket_Type;
      Buffer : out Ada.Streams.Stream_Element_Array;
      Last   : out Ada.Streams.Stream_Element_Offset)
   is
      Recvd : Interfaces.Integer_64;
   begin
      Require_Open (Self);
      if Buffer'Length = 0 then
         Last := Buffer'First - 1;
         return;
      end if;

      Recvd := C_Socket_Recv
        (FD    => Self.FD,
         Buf   => Buffer (Buffer'First)'Address,
         Len   => Interfaces.C.size_t (Buffer'Length),
         Flags => 0);

      if Recvd < 0 then
         Raise_IO_Error ("recv() failed");
      elsif Recvd = 0 then
         Last := Buffer'First - 1;
      else
         Last := Buffer'First + Ada.Streams.Stream_Element_Offset (Recvd) - 1;
      end if;
   end Receive;

   procedure Receive_With_Timestamp
     (Self          : Socket_Type;
      Buffer        : out Ada.Streams.Stream_Element_Array;
      Last          : out Ada.Streams.Stream_Element_Offset;
      Timestamp     : out GNAT.C_Time.timespec;
      Has_Timestamp : out Boolean)
   is
      Sec    : Interfaces.Integer_64 := 0;
      Nsec   : Interfaces.Integer_64 := 0;
      Has_TS : Interfaces.C.int := 0;
      Recvd  : Interfaces.Integer_64;
   begin
      Require_Open (Self);
      Timestamp := (tv_sec => 0, tv_nsec => 0);
      Has_Timestamp := False;

      if Buffer'Length = 0 then
         Last := Buffer'First - 1;
         return;
      end if;

      Recvd := C_Socket_Recvmsg_Timestamp
        (FD            => Self.FD,
         Buf           => Buffer (Buffer'First)'Address,
         Len           => Interfaces.C.size_t (Buffer'Length),
         TV_Sec        => Sec,
         TV_Nsec       => Nsec,
         Has_Timestamp => Has_TS);

      if Recvd < 0 then
         Raise_IO_Error ("recvmsg() failed");
      elsif Recvd = 0 then
         Last := Buffer'First - 1;
      else
         Last := Buffer'First + Ada.Streams.Stream_Element_Offset (Recvd) - 1;
      end if;

      Has_Timestamp := (Has_TS /= 0);
      if Has_Timestamp then
         Timestamp :=
           (tv_sec  => GNAT.C_Time.time_t (Sec),
            tv_nsec => GNAT.C_Time.nsec_t (Nsec));
      end if;
   end Receive_With_Timestamp;

   package body Typed_IO is

      Byte_Count : constant Ada.Streams.Stream_Element_Offset :=
        Ada.Streams.Stream_Element_Offset
          ((Message_Type'Object_Size + System.Storage_Unit - 1) / System.Storage_Unit);

      procedure Send (Socket : Socket_Type; Message : Message_Type) is
         Buf : Ada.Streams.Stream_Element_Array (1 .. Byte_Count)
           with Import, Address => Message'Address;
      begin
         Send_All (Socket, Buf);
      end Send;

      function Receive (Socket : Socket_Type) return Message_Type is
         Msg  : aliased Message_Type;
         Buf  : Ada.Streams.Stream_Element_Array (1 .. Byte_Count)
           with Import, Address => Msg'Address;
         Last : Ada.Streams.Stream_Element_Offset;
      begin
         Receive (Socket, Buf, Last);
         if Last /= Byte_Count then
            raise Socket_Error
              with "Short typed receive: expected" &
              Ada.Streams.Stream_Element_Offset'Image (Byte_Count) &
              " bytes, got" &
              Ada.Streams.Stream_Element_Offset'Image (Last);
         end if;
         return Msg;
      end Receive;

      function Receive
        (Socket        : Socket_Type;
         Timestamp     : out GNAT.C_Time.timespec;
         Has_Timestamp : out Boolean) return Message_Type
      is
         Msg  : aliased Message_Type;
         Buf  : Ada.Streams.Stream_Element_Array (1 .. Byte_Count)
           with Import, Address => Msg'Address;
         Last : Ada.Streams.Stream_Element_Offset;
      begin
         Receive_With_Timestamp (Socket, Buf, Last, Timestamp, Has_Timestamp);
         if Last /= Byte_Count then
            raise Socket_Error
              with "Short typed receive: expected" &
              Ada.Streams.Stream_Element_Offset'Image (Byte_Count) &
              " bytes, got" &
              Ada.Streams.Stream_Element_Offset'Image (Last);
         end if;
         return Msg;
      end Receive;

   end Typed_IO;

   package body Scoped is

      function Make (Socket : Socket_Type) return Guard_Type is
      begin
         return G : Guard_Type do
            G.Sock := Socket;
         end return;
      end Make;

      procedure Adopt (Self : in out Guard_Type; Socket : Socket_Type) is
      begin
         if Self.Sock.Is_Open and then Self.Sock /= Socket then
            Close (Self.Sock);
         end if;
         Self.Sock := Socket;
      end Adopt;

      function Get (Self : Guard_Type) return Socket_Type is
      begin
         return Self.Sock;
      end Get;

      function Is_Open (Self : Guard_Type) return Boolean is
      begin
         return Self.Sock.Is_Open;
      end Is_Open;

      procedure Close (Self : in out Guard_Type) is
      begin
         if Self.Sock.Is_Open then
            Close (Self.Sock);
         end if;
      end Close;

      function Release (Self : in out Guard_Type) return Socket_Type is
         Result : constant Socket_Type := Self.Sock;
      begin
         Self.Sock := No_Socket;
         return Result;
      end Release;

      overriding procedure Finalize (Self : in out Guard_Type) is
      begin
         if Self.Sock.Is_Open then
            begin
               Close (Self.Sock);
            exception
               when others =>
                  Self.Sock := No_Socket;
            end;
         end if;
      end Finalize;

   end Scoped;

end Posix_Utils.Sockets;
