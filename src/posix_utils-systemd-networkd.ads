--  SPDX-License-Identifier: 0BSD

with Ada.Strings.Unbounded;
with Posix_Utils.Process;

--  systemd-networkd .network configuration parser, writer, and service reload helpers.
package Posix_Utils.SystemD.NetworkD is

   Network_Config_Error : exception;

   type DHCP_Mode is (IPv4, IPv6, Yes, No);

   function To_String
     (Mode          : DHCP_Mode;
      Legacy_Format : Boolean := False) return String;

   function Parse_DHCP_Mode (Value : String) return DHCP_Mode;
   function From_Flags (DHCP_v4 : Boolean; DHCP_v6 : Boolean) return DHCP_Mode;

   type Network_Config is record
      Interface_Name : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      DHCP           : DHCP_Mode := Yes;
      IPv4_Address   : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      IPv4_Gateway   : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      IPv6_Address   : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      IPv6_Gateway   : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      DNS            : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      NTP            : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Domains        : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
   end record;

   Default_Config_Dir : constant String := "/etc/systemd/network";

   function Read_Config
     (Adapter    : String;
      Config_Dir : String := Default_Config_Dir) return Network_Config;

   function Read_Config_File (File_Path : String) return Network_Config;

   procedure Write_Config
     (Adapter     : String;
      Config      : Network_Config;
      Config_Dir  : String := Default_Config_Dir;
      Legacy_DHCP : Boolean := False;
      Restart     : Boolean := True;
      Use_Sudo    : Boolean := not Process.Is_Root);

   procedure Write_Config_File
     (File_Path   : String;
      Config      : Network_Config;
      Legacy_DHCP : Boolean := False);

   procedure Restart_Network (Use_Sudo : Boolean := not Process.Is_Root);

end Posix_Utils.SystemD.NetworkD;
