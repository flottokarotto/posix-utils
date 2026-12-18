--  SPDX-License-Identifier: 0BSD

with Ada.IO_Exceptions;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Interfaces.C.Strings;
with Posix_Utils.Errno;

package body Posix_Utils.Network is

   use type Interfaces.C.int;
   use type Interfaces.C.unsigned;
   use type Errno.Error_Number;

   Max_Addresses : constant := 64;

   type C_IP_Addr_T is record
      Address    : Interfaces.C.char_array (1 .. 64);
      Prefix_Len : Interfaces.Unsigned_32;
   end record
     with Convention => C;

   type C_IP_Addr_Array is array (1 .. Max_Addresses) of aliased C_IP_Addr_T
     with Convention => C;

   function C_If_Nametoindex (Ifname : Interfaces.C.Strings.chars_ptr) return Interfaces.C.unsigned
     with Import, Convention => C, External_Name => "pu_if_nametoindex";

   function C_Get_IP_Addresses
     (Iface     : Interfaces.C.Strings.chars_ptr;
      Is_IPv6   : Interfaces.C.int;
      Out_Addrs : out C_IP_Addr_Array;
      Max_Count : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_get_ip_addresses";

   function To_CIDR (Info : IP_Address_Info) return String is
      Prefix_Img : constant String :=
        Ada.Strings.Fixed.Trim (Natural'Image (Info.Prefix_Length), Ada.Strings.Both);
   begin
      return Ada.Strings.Unbounded.To_String (Info.Address) & "/" & Prefix_Img;
   end To_CIDR;

   function Get_Device_Index (Device_Name : String) return Net_Device_Index is
      C_Name : Interfaces.C.Strings.chars_ptr :=
        Interfaces.C.Strings.New_String (Device_Name);
      Idx    : Interfaces.C.unsigned;
   begin
      if Device_Name'Length = 0 then
         Interfaces.C.Strings.Free (C_Name);
         raise Invalid_Argument with "Device_Name cannot be empty";
      end if;

      Idx := C_If_Nametoindex (C_Name);
      Interfaces.C.Strings.Free (C_Name);

      if Idx = 0 then
         raise Device_Not_Found
           with Errno.Format_Error ("Network interface '" & Device_Name & "' not found");
      end if;

      return Net_Device_Index (Idx);
   exception
      when others =>
         Interfaces.C.Strings.Free (C_Name);
         raise;
   end Get_Device_Index;

   function Get_Device_MAC
     (Device_Name : String;
      Sysfs_Root  : String := "/sys/class/net") return String
   is
      Path : constant String := Sysfs_Root & "/" & Device_Name & "/address";
      File : Ada.Text_IO.File_Type;
   begin
      if Device_Name'Length = 0 then
         raise Invalid_Argument with "Device_Name cannot be empty";
      end if;

      begin
         Ada.Text_IO.Open (File => File, Mode => Ada.Text_IO.In_File, Name => Path);
      exception
         when Ada.IO_Exceptions.Name_Error =>
            raise Device_Not_Found with "Network device sysfs entry not found: " & Path;
      end;

      declare
         Line : constant String :=
           Ada.Strings.Fixed.Trim (Ada.Text_IO.Get_Line (File), Ada.Strings.Both);
      begin
         Ada.Text_IO.Close (File);
         return Line;
      end;
   exception
      when others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         raise;
   end Get_Device_MAC;

   function Get_IP_Addresses
     (Adapter : String;
      Family  : Address_Family) return IP_Address_Vectors.Vector
   is
      C_Iface : Interfaces.C.Strings.chars_ptr := Interfaces.C.Strings.New_String (Adapter);
      Buffer  : C_IP_Addr_Array;
      Count   : Interfaces.C.int;
      Result  : IP_Address_Vectors.Vector;
   begin
      if Adapter'Length = 0 then
         Interfaces.C.Strings.Free (C_Iface);
         raise Invalid_Argument with "Adapter cannot be empty";
      end if;

      Count := C_Get_IP_Addresses
        (Iface     => C_Iface,
         Is_IPv6   => (if Family = IPv6 then 1 else 0),
         Out_Addrs => Buffer,
         Max_Count => Max_Addresses);
      Interfaces.C.Strings.Free (C_Iface);

      if Count < 0 then
         declare
            Err : constant Errno.Error_Number := Errno.Last_Error;
         begin
            if Err = 19 then -- ENODEV
               raise Device_Not_Found
                 with Errno.Format_Error ("Network interface '" & Adapter & "' not found", Err);
            else
               raise Network_Error
                 with Errno.Format_Error ("getifaddrs failed for '" & Adapter & "'", Err);
            end if;
         end;
      end if;

      for I in 1 .. Natural (Count) loop
         Result.Append
           (IP_Address_Info'
              (Address       => Ada.Strings.Unbounded.To_Unbounded_String
                 (Interfaces.C.To_Ada (Buffer (I).Address, Trim_Nul => True)),
               Prefix_Length => Natural (Buffer (I).Prefix_Len)));
      end loop;

      return Result;
   exception
      when others =>
         Interfaces.C.Strings.Free (C_Iface);
         raise;
   end Get_IP_Addresses;

   function Get_IPv4_Address (Adapter : String) return String is
      Addrs : constant IP_Address_Vectors.Vector := Get_IP_Addresses (Adapter, IPv4);
   begin
      if Addrs.Is_Empty then
         return "";
      end if;
      return To_CIDR (Addrs.First_Element);
   end Get_IPv4_Address;

   function Get_IPv6_Address (Adapter : String) return String is
      Addrs : constant IP_Address_Vectors.Vector := Get_IP_Addresses (Adapter, IPv6);
   begin
      if Addrs.Is_Empty then
         return "";
      end if;
      return To_CIDR (Addrs.First_Element);
   end Get_IPv6_Address;

end Posix_Utils.Network;
