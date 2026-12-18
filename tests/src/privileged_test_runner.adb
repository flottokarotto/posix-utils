--  SPDX-License-Identifier: 0BSD

with Ada.Calendar;
with Ada.Calendar.Conversions;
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
with Interfaces;
with Interfaces.C;
with Posix_Utils;
with Posix_Utils.Filesystem;
with Posix_Utils.Network;
with Posix_Utils.Process;
with Posix_Utils.Sockets;
with Posix_Utils.SystemD;
with Posix_Utils.Time;
with Test_Framework;

procedure Privileged_Test_Runner is

   use Test_Framework;
   use type Ada.Calendar.Time;
   use type Ada.Streams.Stream_Element;
   use type Ada.Streams.Stream_Element_Array;
   use type Ada.Streams.Stream_Element_Offset;
   use type GNAT.C_Time.time_t;
   use type Interfaces.C.long_long;
   use type Posix_Utils.Process.Group_ID;
   use type Posix_Utils.Process.User_ID;
   use type Posix_Utils.Time.Adjustment_Mode;

   function Trimmed_Output (Res : Posix_Utils.Process.Command_Result) return String is
      Raw : constant String := Ada.Strings.Unbounded.To_String (Res.Stdout);
      Len : Natural := Raw'Length;
   begin
      while Len > 0
        and then (Raw (Raw'First + Len - 1) = ASCII.LF
                  or else Raw (Raw'First + Len - 1) = ASCII.CR
                  or else Raw (Raw'First + Len - 1) = ' ')
      loop
         Len := Len - 1;
      end loop;
      return Ada.Strings.Fixed.Trim
        (Raw (Raw'First .. Raw'First + Len - 1), Ada.Strings.Both);
   end Trimmed_Output;

   function Run_Verify_Drop_Privs return Integer is
      Zero_Raised  : Boolean := False;
      Setuid_Fail  : Boolean := False;
      Clock_Failed : Boolean := False;
   begin
      if not Posix_Utils.Process.Is_Root then
         Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error, "drop-privs helper: not root");
         return 1;
      end if;

      begin
         Posix_Utils.Process.Drop_Privileges_Permanent (0, 0);
      exception
         when Posix_Utils.Process.Privilege_Error =>
            Zero_Raised := True;
      end;
      if not Zero_Raised then
         Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error, "drop-privs(0,0) did not raise");
         return 1;
      end if;

      Posix_Utils.Process.Drop_Privileges_Permanent
        (Target_UID => 65_534,
         Target_GID => 65_534);

      if Posix_Utils.Process.Is_Root
        or else Posix_Utils.Process.Get_Uid /= 65_534
        or else Posix_Utils.Process.Get_Effective_Uid /= 65_534
        or else Posix_Utils.Process.Get_Gid /= 65_534
        or else Posix_Utils.Process.Get_Effective_Gid /= 65_534
      then
         Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error, "drop-privs UID/GID mismatch");
         return 1;
      end if;

      begin
         Posix_Utils.Process.Set_Uid (0);
      exception
         when Posix_Utils.Process.Privilege_Error =>
            Setuid_Fail := True;
      end;
      if not Setuid_Fail then
         Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error, "setuid(0) succeeded after drop");
         return 1;
      end if;

      begin
         Posix_Utils.Time.Adjust_Clock (Offset => 0.1, Max_Slew => 0.5);
      exception
         when Posix_Utils.Time.Time_Error =>
            Clock_Failed := True;
      end;
      if not Clock_Failed then
         Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error, "Adjust_Clock succeeded after drop");
         return 1;
      end if;

      return 0;
   exception
      when E : others =>
         Ada.Text_IO.Put_Line
           (Ada.Text_IO.Standard_Error,
            "drop-privs exception: " & Ada.Exceptions.Exception_Information (E));
         return 1;
   end Run_Verify_Drop_Privs;

   function Run_Verify_Daemonize (Marker_Path : String) return Integer is
      F   : Ada.Text_IO.File_Type;
      PID : Integer;
   begin
      Posix_Utils.Process.Daemonize (No_Change_Directory => True, No_Close => False);
      PID := GNAT.OS_Lib.Pid_To_Integer (GNAT.OS_Lib.Current_Process_Id);
      Ada.Text_IO.Create (F, Ada.Text_IO.Out_File, Marker_Path);
      Ada.Text_IO.Put_Line
        (F, Ada.Strings.Fixed.Trim (Integer'Image (PID), Ada.Strings.Both));
      Ada.Text_IO.Close (F);
      return 0;
   exception
      when others =>
         if Ada.Text_IO.Is_Open (F) then
            Ada.Text_IO.Close (F);
         end if;
         return 1;
   end Run_Verify_Daemonize;

   procedure Test_Time_Privileged is
      Mode      : Posix_Utils.Time.Adjustment_Mode;
      Rem_Slew  : Duration;
      Before    : Ada.Calendar.Time;
      After     : Ada.Calendar.Time;
      Delta_Sec : Duration;
      Nano      : Interfaces.C.long_long;
      Nsec      : Interfaces.C.long_long;
      Sec       : Interfaces.C.long_long;
      TS_Before : GNAT.C_Time.timespec;
   begin
      Begin_Suite ("Posix_Utils.Time (privileged)");

      --  Ensure clean slew state before testing
      Mode := Posix_Utils.Time.Adjust_Clock (Offset => 0.0, Max_Slew => 0.5);
      Assert (Mode = Posix_Utils.Time.Slewed, "Zero offset resets slew cleanly");

      Mode := Posix_Utils.Time.Adjust_Clock (Offset => 0.25, Max_Slew => 0.5);
      Assert (Mode = Posix_Utils.Time.Slewed, "Positive offset <= Max_Slew returns Slewed");
      Rem_Slew := Posix_Utils.Time.Remaining_Slew;
      Assert (Rem_Slew >= 0.05 and then Rem_Slew <= 0.30,
              "Remaining_Slew reflects positive adjtime delta");

      Mode := Posix_Utils.Time.Adjust_Clock (Offset => -0.20, Max_Slew => 0.5);
      Assert (Mode = Posix_Utils.Time.Slewed, "Negative offset within Max_Slew returns Slewed");
      Rem_Slew := Posix_Utils.Time.Remaining_Slew;
      Assert (Rem_Slew <= -0.05 and then Rem_Slew >= -0.25,
              "Remaining_Slew reflects negative adjtime delta");

      Mode := Posix_Utils.Time.Adjust_Clock (Offset => 0.0, Max_Slew => 0.5);
      Assert (Mode = Posix_Utils.Time.Slewed, "Cancel slew with 0.0 offset");
      Rem_Slew := Posix_Utils.Time.Remaining_Slew;
      Assert (abs Rem_Slew < 0.02, "Remaining_Slew cleared after 0.0 adjtime");

      Before := Ada.Calendar.Clock;
      Mode := Posix_Utils.Time.Adjust_Clock (Offset => 10.0, Max_Slew => 0.5);
      After := Ada.Calendar.Clock;
      Assert (Mode = Posix_Utils.Time.Stepped, "Large offset > Max_Slew returns Stepped");
      Delta_Sec := After - Before;
      Assert (Delta_Sec >= 8.0 and then Delta_Sec <= 15.0,
              "Clock stepped forward by ~10s");

      Nano := Ada.Calendar.Conversions.To_Unix_Nano_Time (Before);
      Nsec := Nano mod 1_000_000_000;
      Sec  := (Nano - Nsec) / 1_000_000_000;
      TS_Before :=
        (tv_sec  => GNAT.C_Time.time_t (Sec),
         tv_nsec => GNAT.C_Time.nsec_t (Nsec));
      Mode := Posix_Utils.Time.Set_Clock (Target => TS_Before, Max_Slew => 0.5);
      Assert (Mode = Posix_Utils.Time.Stepped, "Set_Clock(timespec) stepped clock back");
      Assert (abs (Ada.Calendar.Clock - Before) < 5.0,
              "Clock restored close to original wall time");

      Mode := Posix_Utils.Time.Set_Clock
        (Target   => Ada.Calendar.Clock + 0.20,
         Max_Slew => 0.5);
      Assert (Mode = Posix_Utils.Time.Slewed,
              "Set_Clock(Calendar.Time) within Max_Slew slews");
      Rem_Slew := Posix_Utils.Time.Remaining_Slew;
      Assert (Rem_Slew > 0.01, "Set_Clock slew queued in kernel");

      Posix_Utils.Time.Adjust_Clock (Offset => 0.0, Max_Slew => 0.5);
      Pass_Test ("Adjust_Clock slew/step, Remaining_Slew, Set_Clock(timespec/Calendar.Time)");
   exception
      when E : others =>
         Fail_Test ("Time (privileged)", Ada.Exceptions.Exception_Information (E));
   end Test_Time_Privileged;

   procedure Test_Sockets_Packet_Privileged is
      Ether_Test : constant Interfaces.Unsigned_16 := 16#88B5#;
      Lo_Idx     : Posix_Utils.Network.Net_Device_Index;
      Rx         : Posix_Utils.Sockets.Socket_Type;
      Tx         : Posix_Utils.Sockets.Socket_Type;
      Rx_Guard   : Posix_Utils.Sockets.Scoped_Socket;
      Tx_Guard   : Posix_Utils.Sockets.Scoped_Socket;
      Frame      : Ada.Streams.Stream_Element_Array (1 .. 60) := [others => 0];
      Tag        : constant String := "POSIX_UTILS_RAW";
      Buf        : Ada.Streams.Stream_Element_Array (1 .. 128);
      Last       : Ada.Streams.Stream_Element_Offset := 0;
      TS         : GNAT.C_Time.timespec;
      Has_TS     : Boolean := False;
   begin
      Begin_Suite ("Posix_Utils.Sockets (AF_PACKET)");
      Lo_Idx := Posix_Utils.Network.Get_Device_Index ("lo");

      Rx.Open_Packet_Raw (Ether_Type => Ether_Test);
      Rx_Guard.Adopt (Rx);
      Rx.Bind_Packet (If_Index => Lo_Idx, Ether_Type => Ether_Test);
      Rx.Set_Timestamp_Ns (True);
      Rx.Set_Receive_Timeout (2.0);

      Tx.Open_Packet_Raw (Ether_Type => Ether_Test);
      Tx_Guard.Adopt (Tx);
      Tx.Bind_Packet (If_Index => Lo_Idx, Ether_Type => Ether_Test);

      Frame (13) := 16#88#;
      Frame (14) := 16#B5#;
      for I in Tag'Range loop
         Frame (Ada.Streams.Stream_Element_Offset (15 + I - Tag'First)) :=
           Ada.Streams.Stream_Element (Character'Pos (Tag (I)));
      end loop;

      Tx.Send_All (Frame);
      Rx.Receive_With_Timestamp (Buf, Last, TS, Has_TS);

      Assert (Last >= Frame'Length, "Received full raw Ethernet frame");
      Assert (Buf (13) = 16#88# and then Buf (14) = 16#B5#, "EtherType 0x88B5 preserved");
      Assert (Buf (15 .. 29) = Frame (15 .. 29), "AF_PACKET payload matches");
      Assert (Has_TS, "SO_TIMESTAMPNS timestamp delivered on AF_PACKET");
      Assert (TS.tv_sec > 1_700_000_000, "Kernel packet timestamp plausible");

      Pass_Test ("AF_PACKET raw loopback send/receive with SO_TIMESTAMPNS");
   exception
      when E : others =>
         Fail_Test ("Sockets (AF_PACKET)", Ada.Exceptions.Exception_Information (E));
   end Test_Sockets_Packet_Privileged;

   procedure Test_Process_Privileged is
      Self_Path   : constant String := Ada.Command_Line.Command_Name;
      Marker_Path : constant String := "/tmp/posix_utils_daemon_marker";
      Drop_Args   : Posix_Utils.Process.Argument_List;
      Daemon_Args : Posix_Utils.Process.Argument_List;
      Res         : Posix_Utils.Process.Command_Result;
      Ready       : Boolean := False;
      F           : Ada.Text_IO.File_Type;
      Pid_Line    : String (1 .. 64) := [others => ' '];
      Pid_Len     : Natural := 0;
   begin
      Begin_Suite ("Posix_Utils.Process (privileged)");

      Assert (Posix_Utils.Process.Is_Root, "Main process runs as root");
      Assert (Posix_Utils.Process.Get_Uid = 0, "Get_Uid = 0");
      Assert (Posix_Utils.Process.Get_Effective_Uid = 0, "Get_Effective_Uid = 0");

      Drop_Args.Append ("--verify-drop-privs");
      Res := Posix_Utils.Process.Spawn (Self_Path, Drop_Args);
      Assert
        (Posix_Utils.Process.Succeeded (Res),
         "Drop_Privileges_Permanent verified in child: " &
         Ada.Strings.Unbounded.To_String (Res.Stderr));

      if Ada.Directories.Exists (Marker_Path) then
         Ada.Directories.Delete_File (Marker_Path);
      end if;

      Daemon_Args.Append ("--verify-daemonize");
      Daemon_Args.Append (Marker_Path);
      Res := Posix_Utils.Process.Spawn (Self_Path, Daemon_Args);
      Assert (Posix_Utils.Process.Succeeded (Res), "Daemonize helper parent exited 0");

      for Attempt in 1 .. 60 loop
         if Ada.Directories.Exists (Marker_Path) then
            begin
               Ada.Text_IO.Open (F, Ada.Text_IO.In_File, Marker_Path);
               if not Ada.Text_IO.End_Of_File (F) then
                  Ada.Text_IO.Get_Line (F, Pid_Line, Pid_Len);
                  Ready := Pid_Len > 0;
               end if;
               Ada.Text_IO.Close (F);
            exception
               when others =>
                  if Ada.Text_IO.Is_Open (F) then
                     Ada.Text_IO.Close (F);
                  end if;
            end;
            exit when Ready;
         end if;
         delay 0.05;
      end loop;

      Assert (Ready, "Daemonized grandchild wrote non-empty PID marker");
      if Ada.Directories.Exists (Marker_Path) then
         Ada.Directories.Delete_File (Marker_Path);
      end if;

      Pass_Test ("Drop_Privileges_Permanent (CERT POS37-C) and Daemonize");
   exception
      when E : others =>
         if Ada.Text_IO.Is_Open (F) then
            Ada.Text_IO.Close (F);
         end if;
         Fail_Test ("Process (privileged)", Ada.Exceptions.Exception_Information (E));
   end Test_Process_Privileged;

   procedure Test_Filesystem_Privileged is
      Root_Dir : constant String := "/tmp/posix_utils_priv_chown";
      Sub_Dir  : constant String := Root_Dir & "/sub";
      Test_F   : constant String := Sub_Dir & "/file.txt";
      F        : Ada.Text_IO.File_Type;
      Stat_Args : Posix_Utils.Process.Argument_List;
      Res      : Posix_Utils.Process.Command_Result;
   begin
      Begin_Suite ("Posix_Utils.Filesystem (privileged)");

      if Ada.Directories.Exists (Root_Dir) then
         Ada.Directories.Delete_Tree (Root_Dir);
      end if;
      Ada.Directories.Create_Path (Sub_Dir);

      Ada.Text_IO.Create (F, Ada.Text_IO.Out_File, Test_F);
      Ada.Text_IO.Put_Line (F, "ownership test");
      Ada.Text_IO.Close (F);

      Posix_Utils.Filesystem.Change_Ownership
        (Path      => Root_Dir,
         User      => "nobody",
         Group     => "nogroup",
         Recursive => True);

      Stat_Args.Append ("-c");
      Stat_Args.Append ("%u:%g");
      Stat_Args.Append (Test_F);
      Res := Posix_Utils.Process.Spawn ("stat", Stat_Args);
      Assert (Posix_Utils.Process.Succeeded (Res), "stat succeeded after nobody:nogroup chown");
      Assert_Equal ("65534:65534", Trimmed_Output (Res), "Recursive Change_Ownership by name");

      Posix_Utils.Filesystem.Change_Ownership
        (Path      => Root_Dir,
         UID       => 0,
         GID       => 0,
         Recursive => True);

      Res := Posix_Utils.Process.Spawn ("stat", Stat_Args);
      Assert (Posix_Utils.Process.Succeeded (Res), "stat succeeded after 0:0 chown");
      Assert_Equal ("0:0", Trimmed_Output (Res), "Recursive Change_Ownership by UID/GID");

      Ada.Directories.Delete_Tree (Root_Dir);
      Pass_Test ("Recursive Change_Ownership by user/group name and numeric UID/GID");
   exception
      when E : others =>
         if Ada.Text_IO.Is_Open (F) then
            Ada.Text_IO.Close (F);
         end if;
         Fail_Test ("Filesystem (privileged)", Ada.Exceptions.Exception_Information (E));
   end Test_Filesystem_Privileged;

   procedure Test_SystemD_Privileged is
      Unit_Name : constant String := "posix-utils-test.service";
      Unit_Path : constant String := "/etc/systemd/system/" & Unit_Name;
      F         : Ada.Text_IO.File_Type;

      procedure Cleanup_Unit is
         Reload_Args : Posix_Utils.Process.Argument_List;
      begin
         if Posix_Utils.SystemD.Is_Unit_Active (Unit_Name) then
            begin
               Posix_Utils.SystemD.Stop_Unit (Unit_Name);
            exception
               when others =>
                  null;
            end;
         end if;
         begin
            Posix_Utils.SystemD.Disable_Unit (Unit_Name);
         exception
            when others =>
               null;
         end;
         if Ada.Directories.Exists (Unit_Path) then
            Ada.Directories.Delete_File (Unit_Path);
         end if;
         Reload_Args.Append ("daemon-reload");
         Posix_Utils.Process.Run ("systemctl", Reload_Args);
      exception
         when others =>
            null;
      end Cleanup_Unit;

      Reload_Args  : Posix_Utils.Process.Argument_List;
      Enabled_Args : Posix_Utils.Process.Argument_List;
      TZ_Args      : Posix_Utils.Process.Argument_List;
      NTP_Args     : Posix_Utils.Process.Argument_List;
      Date_Args    : Posix_Utils.Process.Argument_List;
      Res          : Posix_Utils.Process.Command_Result;
   begin
      Begin_Suite ("Posix_Utils.SystemD (privileged)");

      Ada.Text_IO.Create (F, Ada.Text_IO.Out_File, Unit_Path);
      Ada.Text_IO.Put_Line (F, "[Unit]");
      Ada.Text_IO.Put_Line (F, "Description=Posix_Utils CI Test Service");
      Ada.Text_IO.Put_Line (F, "");
      Ada.Text_IO.Put_Line (F, "[Service]");
      Ada.Text_IO.Put_Line (F, "Type=simple");
      Ada.Text_IO.Put_Line (F, "ExecStart=/bin/sleep 300");
      Ada.Text_IO.Put_Line (F, "ExecReload=/bin/true");
      Ada.Text_IO.Put_Line (F, "");
      Ada.Text_IO.Put_Line (F, "[Install]");
      Ada.Text_IO.Put_Line (F, "WantedBy=multi-user.target");
      Ada.Text_IO.Close (F);

      Reload_Args.Append ("daemon-reload");
      Posix_Utils.Process.Run ("systemctl", Reload_Args);

      Assert (not Posix_Utils.SystemD.Is_Unit_Active (Unit_Name), "Unit initially inactive");

      Enabled_Args.Append ("is-enabled");
      Enabled_Args.Append (Unit_Name);

      Posix_Utils.SystemD.Enable_Unit (Unit_Name);
      Res := Posix_Utils.Process.Spawn ("systemctl", Enabled_Args);
      Assert_Equal ("enabled", Trimmed_Output (Res), "Enable_Unit enabled service");

      Posix_Utils.SystemD.Start_Unit (Unit_Name);
      Assert (Posix_Utils.SystemD.Is_Unit_Active (Unit_Name), "Start_Unit activated service");

      Posix_Utils.SystemD.Reload_Unit (Unit_Name);
      Assert (Posix_Utils.SystemD.Is_Unit_Active (Unit_Name), "Reload_Unit kept service active");

      Posix_Utils.SystemD.Restart_Unit (Unit_Name);
      Assert (Posix_Utils.SystemD.Is_Unit_Active (Unit_Name), "Restart_Unit restarted service");

      Posix_Utils.SystemD.Stop_Unit (Unit_Name);
      Assert (not Posix_Utils.SystemD.Is_Unit_Active (Unit_Name), "Stop_Unit stopped service");

      Posix_Utils.SystemD.Disable_Unit (Unit_Name);
      Res := Posix_Utils.Process.Spawn ("systemctl", Enabled_Args);
      Assert
        (not Posix_Utils.Process.Succeeded (Res)
         or else Trimmed_Output (Res) = "disabled",
         "Disable_Unit disabled service");

      Ada.Directories.Delete_File (Unit_Path);
      Posix_Utils.Process.Run ("systemctl", Reload_Args);

      Posix_Utils.SystemD.Set_Hostname ("posix-utils-vm");
      Res := Posix_Utils.Process.Spawn ("hostname");
      Assert (Posix_Utils.Process.Succeeded (Res), "hostname query succeeded");
      Assert_Equal ("posix-utils-vm", Trimmed_Output (Res), "Set_Hostname updated hostname");

      Posix_Utils.SystemD.Set_Timezone ("Europe/Berlin");
      TZ_Args.Append ("show");
      TZ_Args.Append ("-p");
      TZ_Args.Append ("Timezone");
      TZ_Args.Append ("--value");
      Res := Posix_Utils.Process.Spawn ("timedatectl", TZ_Args);
      Assert (Posix_Utils.Process.Succeeded (Res), "timedatectl Timezone query succeeded");
      Assert_Equal ("Europe/Berlin", Trimmed_Output (Res), "Set_Timezone updated timezone");

      NTP_Args.Append ("show");
      NTP_Args.Append ("-p");
      NTP_Args.Append ("NTP");
      NTP_Args.Append ("--value");

      Posix_Utils.SystemD.Set_NTP (False);
      Res := Posix_Utils.Process.Spawn ("timedatectl", NTP_Args);
      Assert_Equal ("no", Trimmed_Output (Res), "Set_NTP(False) disabled NTP");

      Posix_Utils.SystemD.Set_Time ("2026-06-15 12:34:56");
      Date_Args.Append ("+%Y-%m-%d");
      Res := Posix_Utils.Process.Spawn ("date", Date_Args);
      Assert_Equal ("2026-06-15", Trimmed_Output (Res), "Set_Time set system date");

      Posix_Utils.SystemD.Set_NTP (True);
      Res := Posix_Utils.Process.Spawn ("timedatectl", NTP_Args);
      Assert_Equal ("yes", Trimmed_Output (Res), "Set_NTP(True) enabled NTP");

      Posix_Utils.SystemD.Set_NTP (False);
      Pass_Test ("SystemD unit lifecycle, hostnamectl, timedatectl timezone/NTP/time");
   exception
      when E : others =>
         if Ada.Text_IO.Is_Open (F) then
            Ada.Text_IO.Close (F);
         end if;
         Cleanup_Unit;
         Fail_Test ("SystemD (privileged)", Ada.Exceptions.Exception_Information (E));
   end Test_SystemD_Privileged;

begin
   if Ada.Command_Line.Argument_Count = 1
     and then Ada.Command_Line.Argument (1) = "--verify-drop-privs"
   then
      Ada.Command_Line.Set_Exit_Status
        (Ada.Command_Line.Exit_Status (Run_Verify_Drop_Privs));
      return;
   elsif Ada.Command_Line.Argument_Count = 2
     and then Ada.Command_Line.Argument (1) = "--verify-daemonize"
   then
      Ada.Command_Line.Set_Exit_Status
        (Ada.Command_Line.Exit_Status
           (Run_Verify_Daemonize (Ada.Command_Line.Argument (2))));
      return;
   end if;

   if not Posix_Utils.Process.Is_Root then
      Ada.Text_IO.Put_Line
        (Ada.Text_IO.Standard_Error,
         "ERROR: privileged_test_runner must be executed as root (e.g. inside the QEMU test VM).");
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;

   --  Stop NTP before running clock tests so systemd-timesyncd does not interfere.
   begin
      Posix_Utils.SystemD.Set_NTP (False);
   exception
      when others =>
         null;
   end;

   Test_Time_Privileged;
   Test_Sockets_Packet_Privileged;
   Test_Process_Privileged;
   Test_Filesystem_Privileged;
   Test_SystemD_Privileged;

   Ada.Command_Line.Set_Exit_Status
     (Ada.Command_Line.Exit_Status (Report_And_Get_Exit_Code));
end Privileged_Test_Runner;
