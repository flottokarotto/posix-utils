--  SPDX-License-Identifier: 0BSD

with Ada.Containers.Vectors;
with Ada.Strings.Unbounded;

--  Network interface queries (index, MAC address, IPv4/IPv6 addresses and prefix lengths).
package Posix_Utils.Network is

   Device_Not_Found : exception;
   Network_Error    : exception;

   type Net_Device_Index is new Positive;
   function "*" (L, R : Net_Device_Index) return Net_Device_Index is abstract;
   function "/" (L, R : Net_Device_Index) return Net_Device_Index is abstract;
   function "+" (L, R : Net_Device_Index) return Net_Device_Index is abstract;
   function "-" (L, R : Net_Device_Index) return Net_Device_Index is abstract;

   type Address_Family is (IPv4, IPv6);

   type IP_Address_Info is record
      Address       : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Prefix_Length : Natural := 0;
   end record;

   package IP_Address_Vectors is new Ada.Containers.Vectors
     (Index_Type   => Positive,
      Element_Type => IP_Address_Info);

   function To_CIDR (Info : IP_Address_Info) return String;

   function Get_Device_Index (Device_Name : String) return Net_Device_Index;
   function Get_Device_MAC
     (Device_Name : String;
      Sysfs_Root  : String := "/sys/class/net") return String;

   function Get_IP_Addresses
     (Adapter : String;
      Family  : Address_Family) return IP_Address_Vectors.Vector;

   --  Convenience helpers returning the first matching address in CIDR notation ("addr/prefix"),
   --  or "" if the interface has no address of that family. Raises Device_Not_Found if missing.
   function Get_IPv4_Address (Adapter : String) return String;
   function Get_IPv6_Address (Adapter : String) return String;

end Posix_Utils.Network;
