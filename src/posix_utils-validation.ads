--  SPDX-License-Identifier: 0BSD

--  Pure-Ada network and system input validators.
package Posix_Utils.Validation is

   function Is_Valid_IPv4 (Input : String) return Boolean;
   function Is_Valid_IPv4_CIDR (Input : String) return Boolean;
   function Is_Valid_IPv6 (Input : String) return Boolean;
   function Is_Valid_IPv6_CIDR (Input : String) return Boolean;
   function Is_Valid_Hostname (Input : String) return Boolean;
   function Is_Valid_Email (Input : String) return Boolean;

   function Is_Valid_Timezone
     (Input         : String;
      Check_Exists  : Boolean := True;
      Zoneinfo_Root : String := "/usr/share/zoneinfo") return Boolean;

end Posix_Utils.Validation;
