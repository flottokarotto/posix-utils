--  Linux non-x86_64 (aarch64, etc.) struct epoll_event layout (naturally
--  aligned, 16 bytes: 4-byte events, 4-byte pad, 8-byte data).
package POSIX_Epoll_Layout is
   pragma Pure;
   Data_Offset : constant := 8;
   Event_Bytes : constant := 16;
   Event_Align : constant := 8;
end POSIX_Epoll_Layout;
