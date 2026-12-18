--  SPDX-License-Identifier: 0BSD

with Ada.Characters.Handling;
with Ada.IO_Exceptions;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Posix_Utils.Validation;

package body Posix_Utils.SystemD.NetworkD is

   use type Ada.Strings.Unbounded.Unbounded_String;

   function To_String
     (Mode          : DHCP_Mode;
      Legacy_Format : Boolean := False) return String
   is
   begin
      if Legacy_Format then
         case Mode is
            when IPv4 => return "V4";
            when IPv6 => return "V6";
            when Yes  => return "yes";
            when No   => return "no";
         end case;
      else
         case Mode is
            when IPv4 => return "ipv4";
            when IPv6 => return "ipv6";
            when Yes  => return "yes";
            when No   => return "no";
         end case;
      end if;
   end To_String;

   function Parse_DHCP_Mode (Value : String) return DHCP_Mode is
      Low : constant String :=
        Ada.Characters.Handling.To_Lower
          (Ada.Strings.Fixed.Trim (Value, Ada.Strings.Both));
   begin
      if Low = "ipv4" or else Low = "v4" then
         return IPv4;
      elsif Low = "ipv6" or else Low = "v6" then
         return IPv6;
      elsif Low = "yes" or else Low = "true" or else Low = "both" then
         return Yes;
      elsif Low = "no" or else Low = "false" or else Low = "none" then
         return No;
      else
         raise Network_Config_Error with "Invalid DHCP mode: '" & Value & "'";
      end if;
   end Parse_DHCP_Mode;

   function From_Flags (DHCP_v4 : Boolean; DHCP_v6 : Boolean) return DHCP_Mode is
   begin
      if DHCP_v4 and then DHCP_v6 then
         return Yes;
      elsif DHCP_v4 then
         return IPv4;
      elsif DHCP_v6 then
         return IPv6;
      else
         return No;
      end if;
   end From_Flags;

   function Read_Config
     (Adapter    : String;
      Config_Dir : String := Default_Config_Dir) return Network_Config
   is
   begin
      if Adapter'Length = 0 then
         raise Invalid_Argument with "Adapter name cannot be empty";
      end if;
      return Read_Config_File (Config_Dir & "/" & Adapter & ".network");
   end Read_Config;

   function Read_Config_File (File_Path : String) return Network_Config is
      type Section_Type is (None, Match_Section, Network_Section, Other_Section);

      File       : Ada.Text_IO.File_Type;
      Section    : Section_Type := None;
      Result     : Network_Config;
      Found_Name : Boolean := False;
   begin
      begin
         Ada.Text_IO.Open (File => File, Mode => Ada.Text_IO.In_File, Name => File_Path);
      exception
         when Ada.IO_Exceptions.Name_Error =>
            raise Network_Config_Error with "Network config file not found: '" & File_Path & "'";
      end;

      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Raw_Line : constant String := Ada.Text_IO.Get_Line (File);
            Line     : constant String := Ada.Strings.Fixed.Trim (Raw_Line, Ada.Strings.Both);
         begin
            if Line'Length = 0 or else Line (Line'First) in '#' | ';' then
               null;
            elsif Line (Line'First) = '[' and then Line (Line'Last) = ']' then
               declare
                  Sec_Name : constant String :=
                    Ada.Characters.Handling.To_Lower
                      (Ada.Strings.Fixed.Trim
                         (Line (Line'First + 1 .. Line'Last - 1), Ada.Strings.Both));
               begin
                  if Sec_Name = "match" then
                     Section := Match_Section;
                  elsif Sec_Name = "network" then
                     Section := Network_Section;
                  else
                     Section := Other_Section;
                  end if;
               end;
            else
               declare
                  Eq : constant Natural := Ada.Strings.Fixed.Index (Line, "=");
               begin
                  if Eq > Line'First then
                     declare
                        Key : constant String :=
                          Ada.Characters.Handling.To_Lower
                            (Ada.Strings.Fixed.Trim
                               (Line (Line'First .. Eq - 1), Ada.Strings.Both));
                        Val : constant String :=
                          (if Eq < Line'Last
                           then Ada.Strings.Fixed.Trim
                             (Line (Eq + 1 .. Line'Last), Ada.Strings.Both)
                           else "");
                     begin
                        case Section is
                           when Match_Section =>
                              if Key = "name" and then Val'Length > 0 then
                                 Result.Interface_Name :=
                                   Ada.Strings.Unbounded.To_Unbounded_String (Val);
                                 Found_Name := True;
                              end if;

                           when Network_Section =>
                              if Key = "dhcp" then
                                 Result.DHCP := Parse_DHCP_Mode (Val);
                              elsif Key = "domains" or else Key = "domain" then
                                 Result.Domains :=
                                   Ada.Strings.Unbounded.To_Unbounded_String (Val);
                              elsif Key = "ntp" then
                                 Result.NTP :=
                                   Ada.Strings.Unbounded.To_Unbounded_String (Val);
                              elsif Key = "dns" then
                                 Result.DNS :=
                                   Ada.Strings.Unbounded.To_Unbounded_String (Val);
                              elsif Key = "address" then
                                 if Validation.Is_Valid_IPv6 (Val)
                                   or else Validation.Is_Valid_IPv6_CIDR (Val)
                                 then
                                    Result.IPv6_Address :=
                                      Ada.Strings.Unbounded.To_Unbounded_String (Val);
                                 elsif Validation.Is_Valid_IPv4_CIDR (Val)
                                   or else Validation.Is_Valid_IPv4 (Val)
                                 then
                                    Result.IPv4_Address :=
                                      Ada.Strings.Unbounded.To_Unbounded_String (Val);
                                 else
                                    raise Network_Config_Error
                                      with "Invalid Address value in '" & File_Path & "': " & Val;
                                 end if;
                              elsif Key = "gateway" then
                                 if Validation.Is_Valid_IPv6 (Val) then
                                    Result.IPv6_Gateway :=
                                      Ada.Strings.Unbounded.To_Unbounded_String (Val);
                                 elsif Validation.Is_Valid_IPv4 (Val) then
                                    Result.IPv4_Gateway :=
                                      Ada.Strings.Unbounded.To_Unbounded_String (Val);
                                 else
                                    raise Network_Config_Error
                                      with "Invalid Gateway value in '" & File_Path & "': " & Val;
                                 end if;
                              end if;

                           when None | Other_Section =>
                              null;
                        end case;
                     end;
                  end if;
               end;
            end if;
         end;
      end loop;

      Ada.Text_IO.Close (File);

      if not Found_Name then
         raise Network_Config_Error
           with "Missing [Match] Name= entry in '" & File_Path & "'";
      end if;

      return Result;
   exception
      when others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         raise;
   end Read_Config_File;

   procedure Write_Config
     (Adapter     : String;
      Config      : Network_Config;
      Config_Dir  : String := Default_Config_Dir;
      Legacy_DHCP : Boolean := False;
      Restart     : Boolean := True;
      Use_Sudo    : Boolean := not Process.Is_Root)
   is
      Effective : Network_Config := Config;
   begin
      if Adapter'Length = 0 then
         raise Invalid_Argument with "Adapter name cannot be empty";
      end if;

      if Effective.Interface_Name = Ada.Strings.Unbounded.Null_Unbounded_String then
         Effective.Interface_Name := Ada.Strings.Unbounded.To_Unbounded_String (Adapter);
      end if;

      Write_Config_File
        (File_Path   => Config_Dir & "/" & Adapter & ".network",
         Config      => Effective,
         Legacy_DHCP => Legacy_DHCP);

      if Restart then
         Restart_Network (Use_Sudo => Use_Sudo);
      end if;
   end Write_Config;

   procedure Write_Config_File
     (File_Path   : String;
      Config      : Network_Config;
      Legacy_DHCP : Boolean := False)
   is
      File : Ada.Text_IO.File_Type;
   begin
      if Config.Interface_Name = Ada.Strings.Unbounded.Null_Unbounded_String then
         raise Network_Config_Error with "Interface_Name cannot be empty";
      end if;

      Ada.Text_IO.Create (File => File, Mode => Ada.Text_IO.Out_File, Name => File_Path);
      Ada.Text_IO.Put_Line (File, "[Match]");
      Ada.Text_IO.Put_Line
        (File, "Name=" & Ada.Strings.Unbounded.To_String (Config.Interface_Name));
      Ada.Text_IO.New_Line (File);
      Ada.Text_IO.Put_Line (File, "[Network]");
      Ada.Text_IO.Put_Line
        (File, "DHCP=" & To_String (Config.DHCP, Legacy_Format => Legacy_DHCP));

      if Config.DNS /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Text_IO.Put_Line (File, "DNS=" & Ada.Strings.Unbounded.To_String (Config.DNS));
      end if;
      if Config.NTP /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Text_IO.Put_Line (File, "NTP=" & Ada.Strings.Unbounded.To_String (Config.NTP));
      end if;
      if Config.Domains /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Text_IO.Put_Line
           (File, "Domains=" & Ada.Strings.Unbounded.To_String (Config.Domains));
      end if;
      if Config.IPv4_Address /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Text_IO.Put_Line
           (File, "Address=" & Ada.Strings.Unbounded.To_String (Config.IPv4_Address));
      end if;
      if Config.IPv6_Address /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Text_IO.Put_Line
           (File, "Address=" & Ada.Strings.Unbounded.To_String (Config.IPv6_Address));
      end if;
      if Config.IPv4_Gateway /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Text_IO.Put_Line
           (File, "Gateway=" & Ada.Strings.Unbounded.To_String (Config.IPv4_Gateway));
      end if;
      if Config.IPv6_Gateway /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Text_IO.Put_Line
           (File, "Gateway=" & Ada.Strings.Unbounded.To_String (Config.IPv6_Gateway));
      end if;

      Ada.Text_IO.Close (File);
   exception
      when others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         raise;
   end Write_Config_File;

   procedure Restart_Network (Use_Sudo : Boolean := not Process.Is_Root) is
   begin
      Restart_Unit ("systemd-networkd", Use_Sudo => Use_Sudo);
   end Restart_Network;

end Posix_Utils.SystemD.NetworkD;
