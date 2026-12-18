--  SPDX-License-Identifier: 0BSD

with Ada.Calendar;
with Ada.Command_Line;
with Ada.Directories;
with Ada.Exceptions;
with Ada.Streams;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with GNAT.C_Time;
with GNAT.OS_Lib;
with GNAT.Sockets;
with Interfaces;
with Posix_Utils;
with Posix_Utils.Certificates;
with Posix_Utils.Errno;
with Posix_Utils.Filesystem;
with Posix_Utils.Inotify;
with Posix_Utils.Memory;
with Posix_Utils.Network;
with Posix_Utils.Process;
with Posix_Utils.Sockets;
with Posix_Utils.System_Info;
with Posix_Utils.SystemD.NetworkD;
with Posix_Utils.Time;
with Posix_Utils.Validation;
with Test_Framework;

procedure Test_Runner is

   use Test_Framework;
   use type Ada.Streams.Stream_Element_Array;
   use type Ada.Streams.Stream_Element_Offset;
   use type GNAT.C_Time.time_t;
   use type Interfaces.Integer_64;
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_64;

   PID_Str  : constant String :=
     Ada.Strings.Fixed.Trim
       (Integer'Image (GNAT.OS_Lib.Pid_To_Integer (GNAT.OS_Lib.Current_Process_Id)),
        Ada.Strings.Both);
   Temp_Dir : constant String := "/tmp/posix_utils_test_" & PID_Str;

   procedure Ensure_Temp_Dir is
   begin
      if not Ada.Directories.Exists (Temp_Dir) then
         Ada.Directories.Create_Directory (Temp_Dir);
      end if;
   end Ensure_Temp_Dir;

   procedure Cleanup_Temp_Dir is
   begin
      if Ada.Directories.Exists (Temp_Dir) then
         Ada.Directories.Delete_Tree (Temp_Dir);
      end if;
   exception
      when others =>
         null;
   end Cleanup_Temp_Dir;

   procedure Test_Errno is
   begin
      Begin_Suite ("Posix_Utils.Errno");
      Posix_Utils.Errno.Set_Error (2); -- ENOENT
      Assert_Equal (2, Integer (Posix_Utils.Errno.Last_Error), "Set/Get errno");
      Assert (Posix_Utils.Errno.Error_Message (2)'Length > 0, "Error_Message non-empty");
      Assert
        (Ada.Strings.Fixed.Index (Posix_Utils.Errno.Format_Error ("open", 2), "errno=2") /= 0,
         "Format_Error contains errno");
      Assert (Posix_Utils.Errno.Is_Would_Block (11), "EAGAIN is would-block");
      Assert (not Posix_Utils.Errno.Is_Would_Block (2), "ENOENT is not would-block");
      Pass_Test ("Errno set, query, format, would-block");
   exception
      when E : others =>
         Fail_Test ("Errno", Ada.Exceptions.Exception_Information (E));
   end Test_Errno;

   procedure Test_Time is
      use type Posix_Utils.Time.Adjustment_Mode;
      Neg_Raised   : Boolean := False;
      Nsec_Raised  : Boolean := False;
      Slew_Perm    : Boolean := False;
      Step_Perm    : Boolean := False;
      Set_TS_Perm  : Boolean := False;
      Set_Cal_Perm : Boolean := False;
      Rem_Slew     : Duration;
   begin
      Begin_Suite ("Posix_Utils.Time");
      Posix_Utils.Time.Tzset;

      Assert (Posix_Utils.Time.Select_Mode (0.25, 0.5) = Posix_Utils.Time.Slewed,
              "Positive offset within Max_Slew is Slewed");
      Assert (Posix_Utils.Time.Select_Mode (-0.25, 0.5) = Posix_Utils.Time.Slewed,
              "Negative offset within Max_Slew is Slewed");
      Assert (Posix_Utils.Time.Select_Mode (0.5, 0.5) = Posix_Utils.Time.Slewed,
              "Exact boundary +Max_Slew is Slewed");
      Assert (Posix_Utils.Time.Select_Mode (-0.5, 0.5) = Posix_Utils.Time.Slewed,
              "Exact boundary -Max_Slew is Slewed");
      Assert (Posix_Utils.Time.Select_Mode (0.501, 0.5) = Posix_Utils.Time.Stepped,
              "Positive offset > Max_Slew is Stepped");
      Assert (Posix_Utils.Time.Select_Mode (-0.501, 0.5) = Posix_Utils.Time.Stepped,
              "Negative offset < -Max_Slew is Stepped");
      Assert (Posix_Utils.Time.Select_Mode (0.0, 0.0) = Posix_Utils.Time.Slewed,
              "Zero offset with Max_Slew=0 is Slewed");
      Assert (Posix_Utils.Time.Select_Mode (0.001, 0.0) = Posix_Utils.Time.Stepped,
              "Non-zero offset with Max_Slew=0 is Stepped");

      begin
         declare
            Dummy : constant Posix_Utils.Time.Adjustment_Mode :=
              Posix_Utils.Time.Select_Mode (0.1, -0.1);
            pragma Unreferenced (Dummy);
         begin
            null;
         end;
      exception
         when Posix_Utils.Invalid_Argument =>
            Neg_Raised := True;
      end;
      Assert (Neg_Raised, "Negative Max_Slew raises Invalid_Argument");

      begin
         Posix_Utils.Time.Set_Clock
           (Target   => (tv_sec => 1_700_000_000, tv_nsec => 1_000_000_000),
            Max_Slew => 0.5);
      exception
         when Posix_Utils.Invalid_Argument =>
            Nsec_Raised := True;
      end;
      Assert (Nsec_Raised, "Out-of-range tv_nsec raises Invalid_Argument");

      Rem_Slew := Posix_Utils.Time.Remaining_Slew;
      Assert (abs Rem_Slew >= 0.0, "Remaining_Slew query succeeded");

      if not Posix_Utils.Process.Is_Root then
         begin
            Posix_Utils.Time.Adjust_Clock (Offset => 0.1, Max_Slew => 0.5);
         exception
            when Posix_Utils.Time.Time_Error =>
               Slew_Perm := True;
         end;
         Assert (Slew_Perm, "Unprivileged Adjust_Clock slew raises Time_Error");

         begin
            Posix_Utils.Time.Adjust_Clock (Offset => 5.0, Max_Slew => 0.5);
         exception
            when Posix_Utils.Time.Time_Error =>
               Step_Perm := True;
         end;
         Assert (Step_Perm, "Unprivileged Adjust_Clock step raises Time_Error");

         begin
            Posix_Utils.Time.Set_Clock
              (Target   => (tv_sec => 1_700_000_000, tv_nsec => 0),
               Max_Slew => 0.5);
         exception
            when Posix_Utils.Time.Time_Error =>
               Set_TS_Perm := True;
         end;
         Assert (Set_TS_Perm, "Unprivileged Set_Clock(timespec) raises Time_Error");

         begin
            Posix_Utils.Time.Set_Clock
              (Target   => Ada.Calendar.Clock,
               Max_Slew => 0.5);
         exception
            when Posix_Utils.Time.Time_Error =>
               Set_Cal_Perm := True;
         end;
         Assert (Set_Cal_Perm, "Unprivileged Set_Clock(Calendar.Time) raises Time_Error");
      end if;

      Pass_Test ("Tzset, Select_Mode, Remaining_Slew, Adjust_Clock/Set_Clock validation");
   exception
      when E : others =>
         Fail_Test ("Time", Ada.Exceptions.Exception_Information (E));
   end Test_Time;

   procedure Test_Memory is
      type Byte_Buf is array (1 .. 32) of Interfaces.Unsigned_8;
      package Buf_Ops is new Posix_Utils.Memory.Operations (Byte_Buf);
      Buf : Byte_Buf := [others => 16#AA#];
      Opt_OK : Boolean;
      Trim_OK : Boolean;
   begin
      Begin_Suite ("Posix_Utils.Memory");
      Buf_Ops.Memset (Buf, 16#55#);
      for B of Buf loop
         Assert (B = 16#55#, "Memset sets all bytes");
      end loop;

      Buf_Ops.Zero (Buf);
      for B of Buf loop
         Assert (B = 0, "Zero clears all bytes");
      end loop;

      Buf_Ops.Memset (Buf, 16#FF#);
      Buf_Ops.Secure_Zero (Buf);
      for B of Buf loop
         Assert (B = 0, "Secure_Zero clears all bytes");
      end loop;

      Opt_OK := Posix_Utils.Memory.Malloc.Set_Option
        (Posix_Utils.Memory.Malloc.Trim_Threshold, 131_072);
      Assert (Opt_OK, "mallopt(M_TRIM_THRESHOLD) succeeded");
      Trim_OK := Posix_Utils.Memory.Malloc.Trim (0);
      Assert (Trim_OK or else not Trim_OK, "malloc_trim callable");
      Pass_Test ("Operations (Memset/Zero/Secure_Zero) and Malloc");
   exception
      when E : others =>
         Fail_Test ("Memory", Ada.Exceptions.Exception_Information (E));
   end Test_Memory;

   procedure Test_Process is
   begin
      Begin_Suite ("Posix_Utils.Process");

      Assert
        (Posix_Utils.Process.Is_Root = (Integer (Posix_Utils.Process.Get_Effective_Uid) = 0),
         "Is_Root matches euid");

      --  Argument vector execution + shell metacharacter injection immunity
      declare
         Args : Posix_Utils.Process.Argument_List;
         Res  : Posix_Utils.Process.Command_Result;
      begin
         Args.Append ("hello; rm -rf /nonexistent && echo INJECTED");
         Res := Posix_Utils.Process.Spawn ("printf", Args);
         Assert (Posix_Utils.Process.Succeeded (Res), "printf succeeded");
         Assert_Equal
           ("hello; rm -rf /nonexistent && echo INJECTED",
            Ada.Strings.Unbounded.To_String (Res.Stdout),
            "No shell interpretation in Spawn");
      end;

      --  Large stdout (>64 KiB) without pipe deadlock or truncation
      declare
         Args : Posix_Utils.Process.Argument_List;
         Res  : Posix_Utils.Process.Command_Result;
      begin
         Args.Append ("-c");
         Args.Append ("head -c 80000 /dev/zero | tr '\0' 'A'");
         Res := Posix_Utils.Process.Spawn ("/bin/sh", Args);
         Assert (Posix_Utils.Process.Succeeded (Res), "80KB output succeeded");
         Assert_Equal
           (80_000,
            Ada.Strings.Unbounded.Length (Res.Stdout),
            "80KB stdout captured completely");
      end;

      --  Stderr separation and non-zero exit code
      declare
         Res : constant Posix_Utils.Process.Command_Result :=
           Posix_Utils.Process.Run_Shell ("echo out_msg; echo err_msg >&2; exit 42");
      begin
         Assert (not Posix_Utils.Process.Succeeded (Res), "Non-zero exit not succeeded");
         Assert_Equal (42, Res.Exit_Code, "Exit code 42");
         Assert
           (Ada.Strings.Fixed.Index (Ada.Strings.Unbounded.To_String (Res.Stdout), "out_msg") /= 0,
            "Stdout captured");
         Assert
           (Ada.Strings.Fixed.Index (Ada.Strings.Unbounded.To_String (Res.Stderr), "err_msg") /= 0,
            "Stderr captured");
      end;

      --  Run raises Process_Error on failure
      declare
         Raised : Boolean := False;
      begin
         begin
            declare
               Dummy : constant String := Posix_Utils.Process.Run ("false");
               pragma Unreferenced (Dummy);
            begin
               null;
            end;
         exception
            when Posix_Utils.Process.Process_Error =>
               Raised := True;
         end;
         Assert (Raised, "Run('false') raises Process_Error");
      end;

      Pass_Test ("Spawn, large stdout, stderr, injection immunity, Run failure");
   exception
      when E : others =>
         Fail_Test ("Process", Ada.Exceptions.Exception_Information (E));
   end Test_Process;

   procedure Test_Filesystem is
      Space  : Posix_Utils.Filesystem.Disk_Space_Info;
      Mounts : Posix_Utils.Filesystem.Mount_Vectors.Vector;
      Tmp_F  : constant String := Temp_Dir & "/chown_test.txt";
      File   : Ada.Text_IO.File_Type;
   begin
      Begin_Suite ("Posix_Utils.Filesystem");
      Space := Posix_Utils.Filesystem.Get_Disk_Space ("/");
      Assert (Space.Total_Bytes > 0, "Total_Bytes > 0 for /");
      Assert (Space.Block_Size > 0, "Block_Size > 0 for /");
      Assert_Equal
        (Space.Usage_Percent,
         Posix_Utils.Filesystem.Get_Disk_Space_Usage ("/"),
         "Get_Disk_Space_Usage matches Get_Disk_Space");

      Mounts := Posix_Utils.Filesystem.Get_Mounts;
      Assert (not Mounts.Is_Empty, "/proc/mounts non-empty");
      Assert (Posix_Utils.Filesystem.Is_Mount_Point ("/"), "/ is a mount point");
      Assert (not Posix_Utils.Filesystem.Is_Mount_Point ("/nonexistent_mount_xyz"),
              "nonexistent path is not mount point");
      Assert (not Posix_Utils.Filesystem.Is_Mount_Point (""),
              "empty path safe in Is_Mount_Point");

      Ada.Text_IO.Create (File, Ada.Text_IO.Out_File, Tmp_F);
      Ada.Text_IO.Put_Line (File, "test");
      Ada.Text_IO.Close (File);

      Posix_Utils.Filesystem.Change_Ownership
        (Path => Tmp_F,
         UID  => Posix_Utils.Process.Get_Effective_Uid,
         GID  => Posix_Utils.Process.Get_Effective_Gid);

      Pass_Test ("Disk space, /proc/mounts, Is_Mount_Point, Change_Ownership");
   exception
      when E : others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         Fail_Test ("Filesystem", Ada.Exceptions.Exception_Information (E));
   end Test_Filesystem;

   procedure Test_Network is
      Idx   : Posix_Utils.Network.Net_Device_Index;
      MAC   : constant String := Posix_Utils.Network.Get_Device_MAC ("lo");
      IPv4  : constant String := Posix_Utils.Network.Get_IPv4_Address ("lo");
      Addrs : Posix_Utils.Network.IP_Address_Vectors.Vector;
      Missing_Raised : Boolean := False;
   begin
      Begin_Suite ("Posix_Utils.Network");
      Idx := Posix_Utils.Network.Get_Device_Index ("lo");
      Assert (Idx'Valid, "lo index is valid");
      Assert (MAC = "00:00:00:00:00:00", "lo MAC is 00:00:00:00:00:00");
      Assert (IPv4 = "127.0.0.1/8", "lo IPv4 is 127.0.0.1/8, got " & IPv4);

      Addrs := Posix_Utils.Network.Get_IP_Addresses ("lo", Posix_Utils.Network.IPv4);
      Assert (not Addrs.Is_Empty, "lo IPv4 list non-empty");

      begin
         declare
            Dummy : constant Posix_Utils.Network.Net_Device_Index :=
              Posix_Utils.Network.Get_Device_Index ("no_such_iface_99");
            pragma Unreferenced (Dummy);
         begin
            null;
         end;
      exception
         when Posix_Utils.Network.Device_Not_Found =>
            Missing_Raised := True;
      end;
      Assert (Missing_Raised, "Nonexistent device raises Device_Not_Found");

      Pass_Test ("Device index, MAC, IPv4 CIDR, Device_Not_Found");
   exception
      when E : others =>
         Fail_Test ("Network", Ada.Exceptions.Exception_Information (E));
   end Test_Network;

   procedure Test_Sockets is
      Stream_Path : constant String := Temp_Dir & "/stream.sock";
      Dgram_Path  : constant String := Temp_Dir & "/dgram.sock";

      function Connect_Outside_Scope (Path : String) return Posix_Utils.Sockets.Socket_Type is
         S : Posix_Utils.Sockets.Socket_Type;
      begin
         S.Open_Unix_Stream;
         S.Connect_Unix (Path);
         return S; -- Survives function scope exit (non-limited handle)
      end Connect_Outside_Scope;
   begin
      Begin_Suite ("Posix_Utils.Sockets");

      --  1. Unix stream client/server + Send_All / Receive + Timeout_Error + As_GNAT/From_GNAT/Release
      declare
         Server       : Posix_Utils.Sockets.Socket_Type;
         Server_Guard : Posix_Utils.Sockets.Scoped_Socket;
         Client       : Posix_Utils.Sockets.Socket_Type;
         Peer         : Posix_Utils.Sockets.Socket_Type;
         Peer_Guard   : Posix_Utils.Sockets.Scoped_Socket;
         Payload      : constant Ada.Streams.Stream_Element_Array (1 .. 5) :=
           [10, 20, 30, 40, 50];
         Buf          : Ada.Streams.Stream_Element_Array (1 .. 16);
         Last         : Ada.Streams.Stream_Element_Offset;
         Timed_Out    : Boolean := False;
      begin
         Server.Open_Unix_Stream;
         Server_Guard.Adopt (Server);
         Assert (Server.Is_Open and then Server_Guard.Is_Open, "Server socket open");
         Server.Bind_Unix (Stream_Path);
         Server.Listen (4);

         Client := Connect_Outside_Scope (Stream_Path);
         Assert (Client.Is_Open, "Returned Socket_Type stays open outside inner scope");

         Server.Accept_Connection (Peer);
         Peer_Guard.Adopt (Peer);
         Assert (Peer.Is_Open, "Accepted peer socket open");

         --  Round-trip Release_FD / From_FD and As_GNAT / From_GNAT
         declare
            Raw_FD_Val : constant Integer := Client.Release_FD;
            GS         : GNAT.Sockets.Socket_Type;
            Via_GNAT   : Posix_Utils.Sockets.Socket_Type;
         begin
            Assert (not Client.Is_Open, "Release_FD detaches handle without closing");
            Client := Posix_Utils.Sockets.From_FD (Raw_FD_Val);
            Assert (Client.Raw_FD = Raw_FD_Val, "From_FD restores handle");

            GS := Client.As_GNAT;
            Via_GNAT := Posix_Utils.Sockets.From_GNAT (GS);
            Assert (Via_GNAT.Raw_FD = Client.Raw_FD, "From_GNAT preserves FD");
            Client := Via_GNAT;
         end;

         Client.Send_All (Payload);
         Peer.Receive (Buf, Last);
         Assert (Last = 5, "Received 5 bytes from scope-escaped Socket_Type");
         Assert (Buf (1 .. 5) = Payload, "Payload matches");

         --  Test Timeout_Error
         Peer.Set_Receive_Timeout (0.05);
         begin
            Peer.Receive (Buf, Last);
         exception
            when Posix_Utils.Sockets.Timeout_Error =>
               Timed_Out := True;
         end;
         Assert (Timed_Out, "Receive timeout raises Timeout_Error");

         --  Test Release_To_GNAT transfers ownership
         declare
            GS : constant GNAT.Sockets.Socket_Type := Client.Release_To_GNAT;
         begin
            Assert (not Client.Is_Open, "Released socket is no longer owned");
            GNAT.Sockets.Close_Socket (GS);
         end;

         --  2. Scoped_Socket closes automatically on scope exit -> peer observes EOF
         declare
            Scoped_Peer : Posix_Utils.Sockets.Socket_Type;
            Peer2_Guard : Posix_Utils.Sockets.Scoped_Socket;
         begin
            declare
               C     : Posix_Utils.Sockets.Socket_Type;
               Guard : Posix_Utils.Sockets.Scoped_Socket :=
                 Posix_Utils.Sockets.Make_Scoped (Posix_Utils.Sockets.No_Socket);
            begin
               C.Open_Unix_Stream;
               C.Connect_Unix (Stream_Path);
               Guard.Adopt (C);
               Assert (Guard.Is_Open, "Scoped_Socket adopted connection");
               Server.Accept_Connection (Scoped_Peer);
               Peer2_Guard.Adopt (Scoped_Peer);
            end; -- Guard finalizes here and closes C

            Scoped_Peer.Set_Receive_Timeout (1.0);
            Scoped_Peer.Receive (Buf, Last);
            Assert (Last = Buf'First - 1, "Scoped_Socket auto-closed client on scope exit (EOF)");
         end;

         --  3. Scoped_Socket.Release transfers ownership out of scope
         declare
            Released_Client : Posix_Utils.Sockets.Socket_Type;
            Released_Peer   : Posix_Utils.Sockets.Socket_Type;
            Peer3_Guard     : Posix_Utils.Sockets.Scoped_Socket;
            Tag_Data        : constant Ada.Streams.Stream_Element_Array (1 .. 3) := [77, 88, 99];
         begin
            declare
               C     : Posix_Utils.Sockets.Socket_Type;
               Guard : Posix_Utils.Sockets.Scoped_Socket;
            begin
               C.Open_Unix_Stream;
               C.Connect_Unix (Stream_Path);
               Guard.Adopt (C);
               Server.Accept_Connection (Released_Peer);
               Peer3_Guard.Adopt (Released_Peer);
               Released_Client := Guard.Release;
               Assert (not Guard.Is_Open, "Guard is empty after Release");
            end; -- Guard finalizes as no-op

            Assert (Released_Client.Is_Open, "Released client stays open outside scope");
            Released_Client.Send_All (Tag_Data);
            Released_Peer.Set_Receive_Timeout (1.0);
            Released_Peer.Receive (Buf, Last);
            Assert (Last = 3 and then Buf (1 .. 3) = Tag_Data,
                    "Released client still transmits data after Guard scope exit");
            Released_Client.Close;
            Assert (not Released_Client.Is_Open, "Explicit Close marks socket closed");
         end;
      end;

      --  4. Unix datagram with SO_TIMESTAMPNS and Typed_IO
      declare
         type Test_Msg is record
            Seq   : Interfaces.Unsigned_64;
            Value : Interfaces.Integer_64;
         end record;
         package Msg_IO is new Posix_Utils.Sockets.Typed_IO (Test_Msg);

         Rx       : Posix_Utils.Sockets.Socket_Type;
         Tx       : Posix_Utils.Sockets.Socket_Type;
         Rx_Guard : Posix_Utils.Sockets.Scoped_Socket;
         Tx_Guard : Posix_Utils.Sockets.Scoped_Socket;
         Sent_Msg : constant Test_Msg := (Seq => 42, Value => -99);
         Recv_Msg : Test_Msg;
         TS       : GNAT.C_Time.timespec;
         Has_TS   : Boolean := False;
      begin
         Rx.Open_Unix_Datagram;
         Rx_Guard.Adopt (Rx);
         Rx.Bind_Unix (Dgram_Path);
         Rx.Set_Timestamp_Ns (True);
         Rx.Set_Receive_Timeout (1.0);

         Tx.Open_Unix_Datagram;
         Tx_Guard.Adopt (Tx);
         Tx.Connect_Unix (Dgram_Path);

         Msg_IO.Send (Tx, Sent_Msg);
         Recv_Msg := Msg_IO.Receive (Rx, TS, Has_TS);
         Assert (Recv_Msg = Sent_Msg, "Typed_IO round-trip matches");
         Assert (Has_TS, "SO_TIMESTAMPNS delivered kernel timestamp");
         Assert (TS.tv_sec > 1_700_000_000, "Kernel timestamp seconds plausible");
      end;

      Pass_Test ("Non-limited Socket_Type, Scoped_Socket RAII/Release, FD/GNAT interop, SO_TIMESTAMPNS, Typed_IO");
   exception
      when E : others =>
         Fail_Test ("Sockets", Ada.Exceptions.Exception_Information (E));
   end Test_Sockets;

   procedure Test_Inotify is
      Dir1 : constant String := Temp_Dir & "/watch1";
      Dir2 : constant String := Temp_Dir & "/watch2";
      W1   : Posix_Utils.Inotify.Watcher;
      W2   : Posix_Utils.Inotify.Watcher;
      WD1  : Posix_Utils.Inotify.Watch_Descriptor;
      WD2  : Posix_Utils.Inotify.Watch_Descriptor;
      Evs1 : Posix_Utils.Inotify.Event_Vectors.Vector;
      Evs2 : Posix_Utils.Inotify.Event_Vectors.Vector;
      F1   : constant String := Dir1 & "/alpha.txt";
      F2   : constant String := Dir2 & "/beta.txt";
      File : Ada.Text_IO.File_Type;
      Saw_Create : Boolean := False;
      Saw_Modify : Boolean := False;
      Saw_Delete : Boolean := False;
   begin
      Begin_Suite ("Posix_Utils.Inotify");
      Ada.Directories.Create_Directory (Dir1);
      Ada.Directories.Create_Directory (Dir2);

      WD1 := W1.Add_Watch (Dir1);
      WD2 := W2.Add_Watch (Dir2);
      Assert (W1.Is_Open and then W2.Is_Open, "Two independent watchers open");

      --  Timeout with no events
      Evs1 := W1.Wait_Events (Timeout => 0.02);
      Assert (Evs1.Is_Empty, "No events initially");

      --  Create, modify, delete in Dir1 and create in Dir2
      Ada.Text_IO.Create (File, Ada.Text_IO.Out_File, F1);
      Ada.Text_IO.Put_Line (File, "hello inotify");
      Ada.Text_IO.Close (File);
      Ada.Directories.Delete_File (F1);

      Ada.Text_IO.Create (File, Ada.Text_IO.Out_File, F2);
      Ada.Text_IO.Close (File);

      Evs1 := W1.Wait_Events (Timeout => 0.5);
      for E of Evs1 loop
         if Ada.Strings.Unbounded.To_String (E.Name) = "alpha.txt" then
            if E.Mask.Create then Saw_Create := True; end if;
            if E.Mask.Modify then Saw_Modify := True; end if;
            if E.Mask.Delete then Saw_Delete := True; end if;
         end if;
      end loop;
      Assert (Saw_Create and then Saw_Modify and then Saw_Delete,
              "Watcher 1 observed Create, Modify, Delete");

      Evs2 := W2.Wait_Events (Timeout => 0.5);
      Assert (not Evs2.Is_Empty, "Watcher 2 observed independent event");
      Assert
        (Ada.Strings.Unbounded.To_String (Evs2.First_Element.Name) = "beta.txt",
         "Watcher 2 saw beta.txt");

      W1.Remove_Watch (WD1);
      W2.Remove_Watch (WD2);
      W1.Close;
      W2.Close;
      Pass_Test ("Multiple concurrent watchers, timeout, create/modify/delete");
   exception
      when E : others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         Fail_Test ("Inotify", Ada.Exceptions.Exception_Information (E));
   end Test_Inotify;

   procedure Test_System_Info is
      SI      : Posix_Utils.System_Info.Sys_Info;
      MI      : Posix_Utils.System_Info.Mem_Info;
      Fix_Path : constant String := Temp_Dir & "/meminfo.txt";
      File    : Ada.Text_IO.File_Type;
      MI_Fix  : Posix_Utils.System_Info.Mem_Info;
   begin
      Begin_Suite ("Posix_Utils.System_Info");
      SI := Posix_Utils.System_Info.Get_Sys_Info;
      Assert (SI.Total_RAM_Bytes > 0, "sysinfo Total_RAM_Bytes > 0");
      Assert (SI.Process_Count > 0, "sysinfo Process_Count > 0");

      MI := Posix_Utils.System_Info.Get_Mem_Info;
      Assert (MI.Total_Bytes > 0, "/proc/meminfo Total_Bytes > 0");
      Assert (MI.Available_Bytes > 0, "/proc/meminfo Available_Bytes > 0");

      --  Synthetic fixture test
      Ada.Text_IO.Create (File, Ada.Text_IO.Out_File, Fix_Path);
      Ada.Text_IO.Put_Line (File, "MemTotal:       1000000 kB");
      Ada.Text_IO.Put_Line (File, "MemFree:         200000 kB");
      Ada.Text_IO.Put_Line (File, "MemAvailable:    750000 kB");
      Ada.Text_IO.Put_Line (File, "Buffers:          50000 kB");
      Ada.Text_IO.Put_Line (File, "Cached:          400000 kB");
      Ada.Text_IO.Close (File);

      MI_Fix := Posix_Utils.System_Info.Get_Mem_Info (Fix_Path);
      Assert (MI_Fix.Total_Bytes = 1_000_000 * 1024, "Fixture Total_Bytes");
      Assert (MI_Fix.Available_Bytes = 750_000 * 1024, "Fixture Available_Bytes");
      Assert_Equal (75, MI_Fix.Available_Percent, "Fixture Available_Percent");

      Pass_Test ("sysinfo(2), live /proc/meminfo, synthetic meminfo fixture");
   exception
      when E : others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         Fail_Test ("System_Info", Ada.Exceptions.Exception_Information (E));
   end Test_System_Info;

   procedure Test_Validation is
   begin
      Begin_Suite ("Posix_Utils.Validation");

      Assert (Posix_Utils.Validation.Is_Valid_IPv4 ("192.168.1.1"), "Valid IPv4");
      Assert (not Posix_Utils.Validation.Is_Valid_IPv4 ("256.1.1.1"), "Invalid IPv4 > 255");
      Assert (not Posix_Utils.Validation.Is_Valid_IPv4 ("01.2.3.4"), "Invalid IPv4 leading zero");
      Assert (Posix_Utils.Validation.Is_Valid_IPv4_CIDR ("10.0.0.0/8"), "Valid IPv4 CIDR");
      Assert (not Posix_Utils.Validation.Is_Valid_IPv4_CIDR ("10.0.0.0/33"), "Invalid IPv4 CIDR");

      Assert (Posix_Utils.Validation.Is_Valid_IPv6 ("::1"), "Valid IPv6 ::1");
      Assert (Posix_Utils.Validation.Is_Valid_IPv6 ("2001:db8::1"), "Valid IPv6 2001:db8::1");
      Assert (Posix_Utils.Validation.Is_Valid_IPv6 ("::ffff:192.0.2.1"), "Valid IPv4-mapped IPv6");
      Assert (not Posix_Utils.Validation.Is_Valid_IPv6 ("2001::db8::1"), "Reject double ::");
      Assert (not Posix_Utils.Validation.Is_Valid_IPv6 ("2001:::1"), "Reject triple :::");
      Assert (Posix_Utils.Validation.Is_Valid_IPv6_CIDR ("fd00::/64"), "Valid IPv6 CIDR");

      Assert (Posix_Utils.Validation.Is_Valid_Hostname ("node-01.example.com"), "Valid hostname");
      Assert (not Posix_Utils.Validation.Is_Valid_Hostname ("-bad.host"), "Invalid leading hyphen");
      Assert (not Posix_Utils.Validation.Is_Valid_Hostname ("bad..host"), "Invalid empty label");

      Assert (Posix_Utils.Validation.Is_Valid_Email ("user.name+tag@example.org"), "Valid email");
      Assert (not Posix_Utils.Validation.Is_Valid_Email ("bad@localhost"), "Email requires domain dot");

      Assert (Posix_Utils.Validation.Is_Valid_Timezone ("Europe/Berlin", Check_Exists => True),
              "Valid existing timezone Europe/Berlin");
      Assert (not Posix_Utils.Validation.Is_Valid_Timezone ("../etc/passwd", Check_Exists => True),
              "Reject path traversal in timezone");
      Assert (not Posix_Utils.Validation.Is_Valid_Timezone ("Mars/Olympus", Check_Exists => True),
              "Reject nonexistent timezone");

      Pass_Test ("IPv4/CIDR, IPv6/CIDR, Hostname, Email, Timezone");
   exception
      when E : others =>
         Fail_Test ("Validation", Ada.Exceptions.Exception_Information (E));
   end Test_Validation;

   procedure Test_NetworkD is
      use Posix_Utils.SystemD.NetworkD;
      Cfg      : Network_Config;
      Read_Back : Network_Config;
      Path     : constant String := Temp_Dir & "/10-eth0.network";
   begin
      Begin_Suite ("Posix_Utils.SystemD.NetworkD");

      Cfg.Interface_Name := Ada.Strings.Unbounded.To_Unbounded_String ("eth0");
      Cfg.DHCP           := From_Flags (DHCP_v4 => True, DHCP_v6 => False);
      Cfg.IPv4_Address   := Ada.Strings.Unbounded.To_Unbounded_String ("192.168.10.20/24");
      Cfg.IPv4_Gateway   := Ada.Strings.Unbounded.To_Unbounded_String ("192.168.10.1");
      Cfg.IPv6_Address   := Ada.Strings.Unbounded.To_Unbounded_String ("fd00::20/64");
      Cfg.IPv6_Gateway   := Ada.Strings.Unbounded.To_Unbounded_String ("fd00::1");
      Cfg.DNS            := Ada.Strings.Unbounded.To_Unbounded_String ("1.1.1.1");
      Cfg.NTP            := Ada.Strings.Unbounded.To_Unbounded_String ("pool.ntp.org");
      Cfg.Domains        := Ada.Strings.Unbounded.To_Unbounded_String ("lab.local");

      Write_Config_File (Path, Cfg, Legacy_DHCP => False);
      Read_Back := Read_Config_File (Path);

      Assert_Equal ("eth0", Ada.Strings.Unbounded.To_String (Read_Back.Interface_Name), "Interface");
      Assert (Read_Back.DHCP = IPv4, "DHCP round-trip");
      Assert_Equal ("192.168.10.20/24", Ada.Strings.Unbounded.To_String (Read_Back.IPv4_Address), "IPv4");
      Assert_Equal ("192.168.10.1", Ada.Strings.Unbounded.To_String (Read_Back.IPv4_Gateway), "IPv4 GW");
      Assert_Equal ("fd00::20/64", Ada.Strings.Unbounded.To_String (Read_Back.IPv6_Address), "IPv6");
      Assert_Equal ("fd00::1", Ada.Strings.Unbounded.To_String (Read_Back.IPv6_Gateway), "IPv6 GW");
      Assert_Equal ("1.1.1.1", Ada.Strings.Unbounded.To_String (Read_Back.DNS), "DNS");
      Assert_Equal ("pool.ntp.org", Ada.Strings.Unbounded.To_String (Read_Back.NTP), "NTP");
      Assert_Equal ("lab.local", Ada.Strings.Unbounded.To_String (Read_Back.Domains), "Domains");

      Assert_Equal ("V4", To_String (IPv4, Legacy_Format => True), "Legacy V4 format");
      Assert (Parse_DHCP_Mode ("v6") = IPv6, "Parse legacy v6");

      Pass_Test ("NetworkD config round-trip and DHCP mode helpers");
   exception
      when E : others =>
         Fail_Test ("NetworkD", Ada.Exceptions.Exception_Information (E));
   end Test_NetworkD;

   procedure Test_Certificates is
      CA_Key     : constant String := Temp_Dir & "/ca.key";
      CA_Cert    : constant String := Temp_Dir & "/ca.crt";
      Other_Key  : constant String := Temp_Dir & "/other_ca.key";
      Other_Cert : constant String := Temp_Dir & "/other_ca.crt";
      Host_Key   : constant String := Temp_Dir & "/host.key";
      Host_Pub   : constant String := Temp_Dir & "/host.pub";
      Host_Crt   : constant String := Temp_Dir & "/host.crt";

      PQ_CA_Key  : constant String := Temp_Dir & "/pq_ca.key";
      PQ_CA_Cert : constant String := Temp_Dir & "/pq_ca.crt";
      PQ_Key     : constant String := Temp_Dir & "/pq_host.key";
      PQ_Crt     : constant String := Temp_Dir & "/pq_host.crt";

      CA_Subj : constant Posix_Utils.Certificates.Subject_Info :=
        (Common_Name  => Ada.Strings.Unbounded.To_Unbounded_String ("Test Root CA"),
         Organization => Ada.Strings.Unbounded.To_Unbounded_String ("PosixUtils"));
      Host_Subj : constant Posix_Utils.Certificates.Subject_Info :=
        (Common_Name  => Ada.Strings.Unbounded.To_Unbounded_String ("device.lab.local"),
         Organization => Ada.Strings.Unbounded.To_Unbounded_String ("PosixUtils"));
      Opts : Posix_Utils.Certificates.Cert_Options;
   begin
      Begin_Suite ("Posix_Utils.Certificates");

      --  1. Classical ECDSA P-256 CA + signed leaf certificate
      Posix_Utils.Certificates.Generate_CA
        (Key_Path  => CA_Key,
         Cert_Path => CA_Cert,
         Subject   => CA_Subj,
         Algorithm => Posix_Utils.Certificates.ECDSA_P256,
         Days      => 30);
      Assert (Ada.Directories.Exists (CA_Key) and then Ada.Directories.Exists (CA_Cert),
              "ECDSA CA key and cert generated");

      Posix_Utils.Certificates.Generate_CA
        (Key_Path  => Other_Key,
         Cert_Path => Other_Cert,
         Subject   => CA_Subj,
         Algorithm => Posix_Utils.Certificates.ECDSA_P256,
         Days      => 30);

      Opts.Algorithm := Posix_Utils.Certificates.ECDSA_P256;
      Opts.Days := 30;
      Opts.DNS_Names.Append ("Device.Lab.Local");
      Opts.IPv4_Addresses.Append ("127.0.0.1/8");

      Posix_Utils.Certificates.Generate_Signed_Cert
        (CA_Key_Path  => CA_Key,
         CA_Cert_Path => CA_Cert,
         Key_Path     => Host_Key,
         Cert_Path    => Host_Crt,
         Subject      => Host_Subj,
         Options      => Opts);
      Assert (Ada.Directories.Exists (Host_Key) and then Ada.Directories.Exists (Host_Crt),
              "ECDSA host key and cert generated");

      Posix_Utils.Certificates.Extract_Public_Key (Host_Key, Host_Pub);
      Assert (Ada.Directories.Exists (Host_Pub), "Public key extracted");

      Assert_Equal
        ("device.lab.local",
         Posix_Utils.Certificates.Get_Certificate_CN (Host_Crt),
         "Get_Certificate_CN");
      Assert
        (Posix_Utils.Certificates.Matches_Hostname (Host_Crt, "DEVICE.lab.local"),
         "Matches_Hostname case-insensitive");
      Assert
        (not Posix_Utils.Certificates.Matches_Hostname (Host_Crt, "other.host"),
         "Matches_Hostname rejects mismatch");

      Assert
        (Posix_Utils.Certificates.Verify_Signed_By_CA (Host_Crt, CA_Cert),
         "SPARKTLS verifies ECDSA leaf signature against issuing CA");
      Assert
        (not Posix_Utils.Certificates.Verify_Signed_By_CA (Host_Crt, Other_Cert),
         "SPARKTLS rejects unrelated CA");

      --  2. Post-Quantum ML-DSA-65 CA + signed leaf certificate
      Posix_Utils.Certificates.Generate_CA
        (Key_Path  => PQ_CA_Key,
         Cert_Path => PQ_CA_Cert,
         Subject   => CA_Subj,
         Algorithm => Posix_Utils.Certificates.ML_DSA_65,
         Days      => 30);

      Opts.Algorithm := Posix_Utils.Certificates.ML_DSA_65;
      Posix_Utils.Certificates.Generate_Signed_Cert
        (CA_Key_Path  => PQ_CA_Key,
         CA_Cert_Path => PQ_CA_Cert,
         Key_Path     => PQ_Key,
         Cert_Path    => PQ_Crt,
         Subject      => Host_Subj,
         Options      => Opts);
      Assert
        (Posix_Utils.Certificates.Verify_Signed_By_CA (PQ_Crt, PQ_CA_Cert),
         "SPARKTLS verifies ML-DSA-65 leaf signature against PQ CA");

      Pass_Test ("ECDSA P-256 & ML-DSA-65 CA/cert gen, SANs, CN check, signature verify");
   exception
      when E : others =>
         Fail_Test ("Certificates", Ada.Exceptions.Exception_Information (E));
   end Test_Certificates;

begin
   Ensure_Temp_Dir;

   Test_Errno;
   Test_Time;
   Test_Memory;
   Test_Process;
   Test_Filesystem;
   Test_Network;
   Test_Sockets;
   Test_Inotify;
   Test_System_Info;
   Test_Validation;
   Test_NetworkD;
   Test_Certificates;

   Cleanup_Temp_Dir;
   Ada.Command_Line.Set_Exit_Status
     (Ada.Command_Line.Exit_Status (Report_And_Get_Exit_Code));
exception
   when others =>
      Cleanup_Temp_Dir;
      raise;
end Test_Runner;
