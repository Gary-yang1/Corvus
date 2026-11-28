package com.acme.session.filter;

import com.acme.session.support.SerialHelper;
import java.io.IOException;
import java.util.Base64;
import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;

public class RememberMeFilter implements Filter {
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        Cookie[] cookies = ((HttpServletRequest) request).getCookies();
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if ("rememberMe".equals(cookie.getName())) {
                    byte[] raw = Base64.getDecoder().decode(cookie.getValue());
                    try {
                        request.setAttribute("principal", SerialHelper.deserialize(raw));
                    } catch (ClassNotFoundException e) {
                        throw new ServletException(e);
                    }
                }
            }
        }
        chain.doFilter(request, response);
    }
}
